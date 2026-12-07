package ccpaoptout_test

import (
	"encoding/json"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/jeffersongoncalves/laravel-go-ccpa-opt-out"
	"github.com/jeffersongoncalves/laravel-go-privacy"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func newApp(t *testing.T) *laraveltest.Client {
	t.Helper()
	return laraveltest.New(t, laravel.Options{
		Drivers:  []db.Driver{sqlite.Driver},
		Packages: []laravel.Package{ccpaoptout.New()},
		Routes: laravel.Routes{Web: func(route *routing.Router, _ *config.Config) {
			route.Get("/", func(r *web.Request) *web.Response {
				allowed := must(ccpaoptout.SaleAllowed(r))
				return web.JSON(allowed)
			}).Middleware(ccpaoptout.HonorGlobalPrivacyControl{})
		}},
	}, laraveltest.Env(map[string]string{
		"APP_KEY":            "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"DATABASE_URL":       "sqlite::memory:",
		"CCPA_OPT_OUT_ROUTE": "ccpa/opt-out",
	}), laraveltest.RefreshDatabase)
}

func TestLedgerReaskRuleAndClaim(t *testing.T) {
	client := newApp(t)
	ctx := client.Context()
	browser := privacy.ForVisitor("abc")
	ann := privacy.NewSubject("User", 1)
	user := privacy.ForUser(ann)
	none := privacy.Details{}

	if !must(ccpaoptout.AllowsSaleOrSharing(ctx, nil)) || !must(ccpaoptout.CanAskToOptIn(ctx, browser, ccpaoptout.SaleSharing)) {
		t.Error("nobody opted out yet")
	}

	must(ccpaoptout.OptIn(ctx, user, ccpaoptout.SaleSharing, none))
	must(ccpaoptout.OptOut(ctx, browser, ccpaoptout.SaleSharing, none))
	must(ccpaoptout.OptOut(ctx, browser, ccpaoptout.LimitSensitive, none))
	if must(ccpaoptout.AllowsSaleOrSharing(ctx, &browser)) || must(ccpaoptout.AllowsSensitiveUse(ctx, &browser)) {
		t.Error("the browser opted out of both")
	}
	if must(ccpaoptout.CanAskToOptIn(ctx, browser, ccpaoptout.SaleSharing)) {
		t.Error("12 months must pass")
	}

	must(ccpaoptout.OptOut(ctx, browser, ccpaoptout.LimitSensitive, none))
	must(ccpaoptout.OptIn(ctx, user, ccpaoptout.LimitSensitive, none))
	if n := len(must(ccpaoptout.Claim(ctx, "abc", ann))); n != 1 {
		t.Errorf("claimed %d: only where the browser decided last", n)
	}
	if !must(ccpaoptout.HasOptedOut(ctx, &user, ccpaoptout.SaleSharing)) || !must(ccpaoptout.AllowsSensitiveUse(ctx, &user)) {
		t.Error("claimed the sale opt-out, kept the user's own sensitive opt-in")
	}
	if n := len(must(ccpaoptout.Claim(ctx, "abc", ann))); n != 0 {
		t.Errorf("claimed %d again", n)
	}
	if n := len(must(ccpaoptout.History(ctx, user, ccpaoptout.SaleSharing))); n != 2 {
		t.Errorf("history = %d", n)
	}

	must(ccpaoptout.OptIn(ctx, browser, ccpaoptout.SaleSharing, none))
	if !must(ccpaoptout.CanAskToOptIn(ctx, browser, ccpaoptout.SaleSharing)) {
		t.Error("opted back in")
	}

	first := must(model.Query[ccpaoptout.Record]().OrderBy("id").First(ctx))
	if model.Delete(ctx, &first) == nil {
		t.Error("append-only")
	}
	must(ccpaoptout.OptOut(ctx, browser, ccpaoptout.SaleSharing, none))
	client.Travel(13 * 30 * 24 * time.Hour)
	if !must(ccpaoptout.CanAskToOptIn(ctx, browser, ccpaoptout.SaleSharing)) {
		t.Error("12 months passed")
	}
}

func TestGPCSignalAndEndpoint(t *testing.T) {
	client := newApp(t)
	gpc := client.WithHeader("Sec-GPC", "1")
	first := gpc.Get("/").AssertOK().AssertSee("false")
	if first.Header.Get("Set-Cookie") == "" {
		t.Error("a new visitor gets an anonymous id")
	}
	gpc.Get("/").AssertOK()
	client.Get("/").AssertOK().AssertSee("false") // the cookie's visitor opted out

	posted := client.PostJSON("/ccpa/opt-out", map[string]any{"right": "limit_sensitive", "opted_out": true}).AssertStatus(201)
	var body map[string]any
	if err := json.Unmarshal([]byte(posted.Body), &body); err != nil || body["action"] != "opted_out" {
		t.Errorf("body = %v %v", body, err)
	}
	client.PostJSON("/ccpa/opt-out", map[string]any{"right": "everything", "opted_out": true}).AssertStatus(422)

	records := must(model.Query[ccpaoptout.Record]().OrderBy("id").Get(client.Context()))
	if len(records) != 2 {
		t.Fatalf("records = %d: GPC recorded once", len(records))
	}
	if *records[0].Source != "gpc" || records[0].Right != ccpaoptout.SaleSharing || *records[1].Source != "form" ||
		*records[0].AnonymousID != *records[1].AnonymousID {
		t.Errorf("records = %+v", records)
	}
}
