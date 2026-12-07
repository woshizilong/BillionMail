package middlewares

import (
	"billionmail-core/internal/service/rbac"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gogf/gf/v2/frame/g"
	"github.com/gogf/gf/v2/net/ghttp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPathToRouteInfo(t *testing.T) {
	tests := []struct {
		name         string
		path         string
		wantModule   string
		wantAction   string
		wantResource string
	}{
		// Standard CRUD operations
		{"domains list", "/api/domains/list", "domains", "read", "domains"},
		{"domains detail", "/api/domains/detail/1", "domains", "read", "domains"},
		{"domains create", "/api/domains/create", "domains", "create", "domains"},
		{"domains update", "/api/domains/update", "domains", "update", "domains"},
		{"domains delete", "/api/domains/delete", "domains", "delete", "domains"},

		// All modules
		{"account", "/api/account/list", "account", "read", "account"},
		{"role", "/api/role/list", "role", "read", "role"},
		{"permission", "/api/permission/list", "permission", "read", "permission"},
		{"mail_boxes", "/api/mail_boxes/list", "mail_boxes", "read", "mail_boxes"},
		{"overview", "/api/overview/list", "overview", "read", "overview"},
		{"dockerapi", "/api/dockerapi/list", "dockerapi", "read", "dockerapi"},
		{"contact", "/api/contact/list", "contact", "read", "contact"},
		{"email_template", "/api/email_template/list", "email_template", "read", "email_template"},
		{"batch_mail", "/api/batch_mail/list", "batch_mail", "read", "batch_mail"},
		{"files", "/api/files/list", "files", "read", "files"},
		{"abnormal_recipient", "/api/abnormal_recipient/list", "abnormal_recipient", "read", "abnormal_recipient"},
		{"languages", "/api/languages/list", "languages", "read", "languages"},
		{"mail_services", "/api/mail_services/list", "mail_services", "read", "mail_services"},
		{"relay", "/api/relay/list", "relay", "read", "relay"},
		{"settings", "/api/settings/list", "settings", "read", "settings"},
		{"subscribe_list", "/api/subscribe_list/list", "subscribe_list", "read", "subscribe_list"},
		{"operation_log", "/api/operation_log/list", "operation_log", "read", "operation_log"},
		{"askai", "/api/askai/list", "askai", "read", "askai"},
		{"tags", "/api/tags/list", "tags", "read", "tags"},
		{"video_outreach", "/api/video_outreach/list", "video_outreach", "read", "video_outreach"},

		// Non-standard actions pass through
		{"custom action", "/api/domains/sync", "domains", "sync", "domains"},
		{"custom action 2", "/api/relay/test", "relay", "test", "relay"},

		// Edge cases
		{"empty path", "", "", "", ""},
		{"root only", "/", "", "", ""},
		{"no module match", "/api/unknown/list", "", "read", "unknown"},
		{"module as suffix", "/api/domains", "domains", "", ""},
		{"nested path", "/api/batch_mail/something/extra", "batch_mail", "something", "batch_mail"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			module, action, resource := PathToRouteInfo(tt.path)
			assert.Equal(t, tt.wantModule, module, "module")
			assert.Equal(t, tt.wantAction, action, "action")
			assert.Equal(t, tt.wantResource, resource, "resource")
		})
	}
}

func TestAuthMiddlewareChain_PublicBypassParity(t *testing.T) {
	jwtSvc := &rbac.JWTService{
		Secret:        "test-auth-bypass-secret",
		AccessExpiry:  time.Hour,
		RefreshExpiry: 24 * time.Hour,
	}
	rbacMw := &RBACMiddleware{}

	s := g.Server("test-auth-bypass-parity")
	s.SetAddr("127.0.0.1:0")
	s.SetAccessLogEnabled(false)
	s.SetErrorLogEnabled(false)
	s.SetDumpRouterMap(false)

	bypassPaths := rbac.PublicAuthBypassPaths()
	require.NotEmpty(t, bypassPaths)

	s.Group("/api", func(group *ghttp.RouterGroup) {
		group.Middleware(jwtSvc.JWTAuthMiddleware)
		group.Middleware(rbacMw.PermissionCheck)

		for _, fullPath := range bypassPaths {
			relPath := strings.TrimPrefix(fullPath, "/api")
			group.ALL(relPath, func(r *ghttp.Request) {
				r.Response.WriteStatus(http.StatusOK, "reached-handler")
			})
		}

		group.GET("/domains/list", func(r *ghttp.Request) {
			r.Response.WriteStatus(http.StatusOK, "reached-handler")
		})
	})

	require.NoError(t, s.Start())
	defer func() {
		_ = s.Shutdown()
	}()

	baseURL := fmt.Sprintf("http://127.0.0.1:%d", s.GetListenedPort())
	client := &http.Client{Timeout: 5 * time.Second}

	for _, path := range bypassPaths {
		t.Run("bypass "+path, func(t *testing.T) {
			resp, err := client.Post(baseURL+path, "application/json", nil)
			require.NoError(t, err)
			defer resp.Body.Close()

			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)

			assert.Equal(t, http.StatusOK, resp.StatusCode, "unauthenticated request to %s should pass both JWT and RBAC middlewares", path)
			assert.Equal(t, "reached-handler", string(body), "request to %s was blocked before reaching handler", path)
		})
	}

	t.Run("protected route rejected without token", func(t *testing.T) {
		resp, err := client.Get(baseURL + "/api/domains/list")
		require.NoError(t, err)
		defer resp.Body.Close()

		rawBody, err := io.ReadAll(resp.Body)
		require.NoError(t, err)

		assert.NotEqual(t, "reached-handler", string(rawBody))
		var body struct {
			Code int `json:"code"`
		}
		require.NoError(t, json.Unmarshal(rawBody, &body))
		assert.Equal(t, 401, body.Code)
	})
}

func TestNoHardcodedAuthBypassPathsInMiddleware(t *testing.T) {
	targets := []struct {
		file     string
		funcName string
	}{
		{file: filepath.Join("..", "rbac", "jwt.go"), funcName: "JWTAuthMiddleware"},
		{file: "rbac.go", funcName: "PermissionCheck"},
	}

	fset := token.NewFileSet()
	for _, target := range targets {
		f, err := parser.ParseFile(fset, target.file, nil, 0)
		require.NoError(t, err)

		var fnDecl *ast.FuncDecl
		for _, decl := range f.Decls {
			if fd, ok := decl.(*ast.FuncDecl); ok && fd.Name.Name == target.funcName {
				fnDecl = fd
				break
			}
		}
		require.NotNil(t, fnDecl, "could not find %s in %s", target.funcName, target.file)

		usesSharedHelper := false
		ast.Inspect(fnDecl.Body, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.CallExpr:
				switch fun := node.Fun.(type) {
				case *ast.Ident:
					if fun.Name == "IsPublicAuthBypassPath" {
						usesSharedHelper = true
					}
				case *ast.SelectorExpr:
					if fun.Sel.Name == "IsPublicAuthBypassPath" {
						usesSharedHelper = true
					}
				}
			case *ast.BinaryExpr:
				if node.Op == token.EQL || node.Op == token.NEQ {
					for _, side := range []ast.Expr{node.X, node.Y} {
						if lit, ok := side.(*ast.BasicLit); ok && lit.Kind == token.STRING {
							if val, err := strconv.Unquote(lit.Value); err == nil && strings.HasPrefix(val, "/api/") {
								t.Errorf(
									"%s:%s hardcodes API path %q; register bypass routes in rbac.publicAuthBypassPaths and call rbac.IsPublicAuthBypassPath instead",
									target.file, target.funcName, val,
								)
							}
						}
					}
				}
			case *ast.CaseClause:
				for _, expr := range node.List {
					if lit, ok := expr.(*ast.BasicLit); ok && lit.Kind == token.STRING {
						if val, err := strconv.Unquote(lit.Value); err == nil && strings.HasPrefix(val, "/api/") {
							t.Errorf(
								"%s:%s hardcodes API path %q in switch case; register bypass routes in rbac.publicAuthBypassPaths and call rbac.IsPublicAuthBypassPath instead",
								target.file, target.funcName, val,
							)
						}
					}
				}
			}
			return true
		})

		assert.True(
			t,
			usesSharedHelper,
			"%s:%s must call rbac.IsPublicAuthBypassPath so JWTAuthMiddleware and RBACMiddleware.PermissionCheck share one bypass list",
			target.file, target.funcName,
		)
	}
}
