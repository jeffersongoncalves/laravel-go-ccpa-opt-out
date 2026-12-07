// Package ccpaoptout is CCPA/CPRA opt-outs for Laravel for Go: an append-only ledger of the
// consumer's "Do Not Sell or Share" (Cal. Civ. Code §1798.120) and "Limit the Use of My Sensitive
// Personal Information" (§1798.121) choices, for users and anonymous visitors; Global Privacy
// Control as a valid opt-out (CCPA Regulations §7025) through HonorGlobalPrivacyControl; the
// 12-month wait before asking to opt back in (§1798.135(c)(4)); an optional POST endpoint and
// claiming a visitor's choices on login.
package ccpaoptout

import (
	"context"
	"crypto/rand"
	"net/http"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/schema"
	"go.laravel.com/web"

	"github.com/jeffersongoncalves/laravel-go-privacy"
)

// Cookie holds a visitor's anonymous id.
const Cookie = "ccpa_opt_out_id"

// Right is an opt-out right.
type Right string

const (
	// SaleSharing opts out of the sale or sharing of personal information (§1798.120).
	SaleSharing Right = "sale_sharing"
	// LimitSensitive limits the use and disclosure of sensitive personal information (§1798.121).
	LimitSensitive Right = "limit_sensitive"
)

// Actions.
const (
	OptedOut = "opted_out"
	OptedIn  = "opted_in"
)

// Record is one immutable opt-out or opt-in. A new choice is a new row; only IPAddress and
// UserAgent may change, so a consumer can still be deidentified.
type Record struct {
	ID          int64
	SubjectType *string
	SubjectID   *string
	AnonymousID *string
	Right       Right
	// Action is OptedOut or OptedIn.
	Action string
	// Source: form, gpc, claimed...
	Source    *string
	IPAddress *string `db:"ip_address"`
	UserAgent *string
	Metadata  *db.JSON[map[string]any]
	CreatedAt time.Time
}

func (Record) TableName() string { return "ccpa_opt_outs" }

// Updating only lets the request details change: record a new choice instead.
func (*Record) Updating(_ context.Context, values db.Values) error {
	for column := range values {
		if column != "ip_address" && column != "user_agent" {
			return privacy.ErrAppendOnly
		}
	}
	return nil
}

// Deleting always fails: deidentify the record instead.
func (*Record) Deleting(context.Context) error { return privacy.ErrAppendOnly }

// IsOptOut reports an opt-out.
func (r Record) IsOptOut() bool { return r.Action == OptedOut }

// Config is from CCPA_OPT_OUT_*.
type Config struct {
	// StoreRequest: CCPA_OPT_OUT_STORE_REQUEST, default true: keep the IP address and user agent
	// of the endpoint and GPC records (requests are kept 24 months, CCPA Regulations §7101).
	StoreRequest bool
	// HonorGPC: CCPA_OPT_OUT_HONOR_GPC, default true: Sec-GPC: 1 opts out of sale and sharing.
	HonorGPC bool
	// ReaskAfter: CCPA_OPT_OUT_REASK_AFTER_MONTHS, default 12: wait this long after an opt-out
	// before asking to opt back in. The consumer can still opt in on their own.
	ReaskAfter privacy.Period
	// Route: CCPA_OPT_OUT_ROUTE, path of the POST endpoint (named ccpa-opt-out.store); empty = none.
	Route string
	// UserKind is the privacy.Subject kind of a logged-in user; defaults to User.
	UserKind string
}

// DefaultConfig is the statutory defaults.
func DefaultConfig() Config {
	return Config{StoreRequest: true, HonorGPC: true, ReaskAfter: privacy.Months(12), UserKind: "User"}
}

// Package registers the ccpa_opt_outs migration and, with a Route, the endpoint in the web group.
type Package struct {
	configure []func(cfg *Config)
	config    Config
}

// New returns the package. configure runs after the env vars.
func New(configure ...func(cfg *Config)) *Package {
	p := &Package{configure: configure, config: DefaultConfig()}
	for _, c := range configure {
		c(&p.config)
	}
	return p
}

// Register reads CCPA_OPT_OUT_*, adds the migration, the service and the endpoint.
func (p *Package) Register(app *laravel.Registrar) error {
	env, def := app.Env(), DefaultConfig()
	cfg := Config{
		StoreRequest: env.Bool("CCPA_OPT_OUT_STORE_REQUEST", def.StoreRequest),
		HonorGPC:     env.Bool("CCPA_OPT_OUT_HONOR_GPC", def.HonorGPC),
		ReaskAfter:   privacy.Months(env.Int("CCPA_OPT_OUT_REASK_AFTER_MONTHS", 12)),
		Route:        env.String("CCPA_OPT_OUT_ROUTE", ""),
		UserKind:     def.UserKind,
	}
	for _, c := range p.configure {
		c(&cfg)
	}
	p.config = cfg
	app.Services(p)
	app.Migrations(Migrations...)
	if route := strings.Trim(cfg.Route, "/"); route != "" {
		app.Web(func(router *routing.Router, _ *config.Config) {
			router.Post("/"+route, RecordChoice).Name("ccpa-opt-out.store")
		})
	}
	return nil
}

// From resolves the registered service.
func From(ctx context.Context) *Package { return laravel.ServicesOf[*Package](ctx) }

func write(ctx context.Context, subject privacy.ConsentSubject, right Right, action string, details privacy.Details) (Record, error) {
	record := Record{Right: right, Action: action, Source: opt(details.Source), IPAddress: opt(details.IPAddress),
		UserAgent: opt(details.UserAgent), CreatedAt: date.Now(ctx)}
	if subject.AnonymousID != "" {
		record.AnonymousID = &subject.AnonymousID
	} else {
		record.SubjectType, record.SubjectID = &subject.User.Kind, &subject.User.ID
	}
	if details.Metadata != nil {
		metadata := db.NewJSON(details.Metadata)
		record.Metadata = &metadata
	}
	err := model.Create(ctx, &record)
	return record, err
}

// OptOut records an opt-out.
func OptOut(ctx context.Context, subject privacy.ConsentSubject, right Right, details privacy.Details) (Record, error) {
	return write(ctx, subject, right, OptedOut, details)
}

// OptIn records that the consumer opts back in. Only ask for it once CanAskToOptIn says so.
func OptIn(ctx context.Context, subject privacy.ConsentSubject, right Right, details privacy.Details) (Record, error) {
	return write(ctx, subject, right, OptedIn, details)
}

func ledger(subject privacy.ConsentSubject) *model.Builder[Record] {
	if subject.AnonymousID != "" {
		return model.Query[Record]().WhereEq("anonymous_id", subject.AnonymousID)
	}
	return model.Query[Record]().WhereEq("subject_type", subject.User.Kind).WhereEq("subject_id", subject.User.ID)
}

// Latest is the subject's latest choice for a right, or nil.
func Latest(ctx context.Context, subject privacy.ConsentSubject, right Right) (*Record, error) {
	record, err := ledger(subject).WhereEq("right", string(right)).OrderByDesc("id").First(ctx)
	if db.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &record, nil
}

// History is every choice, oldest first, for one right ("" = all).
func History(ctx context.Context, subject privacy.ConsentSubject, right Right) ([]Record, error) {
	records := ledger(subject)
	if right != "" {
		records = records.WhereEq("right", string(right))
	}
	return records.OrderBy("id").Get(ctx)
}

// HasOptedOut reports whether the latest choice is an opt-out; false for a nil subject.
func HasOptedOut(ctx context.Context, subject *privacy.ConsentSubject, right Right) (bool, error) {
	if subject == nil {
		return false, nil
	}
	latest, err := Latest(ctx, *subject, right)
	return latest != nil && latest.IsOptOut(), err
}

// AllowsSaleOrSharing reports whether you may sell or share this consumer's personal information.
func AllowsSaleOrSharing(ctx context.Context, subject *privacy.ConsentSubject) (bool, error) {
	out, err := HasOptedOut(ctx, subject, SaleSharing)
	return !out, err
}

// AllowsSensitiveUse reports whether you may use sensitive personal information beyond the
// purposes of §1798.121(a).
func AllowsSensitiveUse(ctx context.Context, subject *privacy.ConsentSubject) (bool, error) {
	out, err := HasOptedOut(ctx, subject, LimitSensitive)
	return !out, err
}

// CanAskToOptIn: never asked, opted in, or the opt-out is older than ReaskAfter.
func CanAskToOptIn(ctx context.Context, subject privacy.ConsentSubject, right Right) (bool, error) {
	latest, err := Latest(ctx, subject, right)
	if err != nil || latest == nil || !latest.IsOptOut() {
		return err == nil, err
	}
	wait := From(ctx).config.ReaskAfter
	return !latest.CreatedAt.AddDate(wait.Years, wait.Months, wait.Days).After(date.Now(ctx)), nil
}

// Claim carries a visitor's choices over to the account they log into. For each right the
// visitor's latest choice is copied (source "claimed", original record id in the metadata)
// unless the user already decided after it. Returns the records created.
func Claim(ctx context.Context, anonymousID string, user privacy.Subject) ([]Record, error) {
	visitor, err := ledger(privacy.ForVisitor(anonymousID)).OrderByDesc("id").Get(ctx)
	if err != nil {
		return nil, err
	}
	seen := map[Right]bool{}
	var claimed []Record
	for _, record := range visitor {
		if seen[record.Right] {
			continue
		}
		seen[record.Right] = true
		own, err := Latest(ctx, privacy.ForUser(user), record.Right)
		if err != nil {
			return claimed, err
		}
		// A claimed record counts as of the choice it copied.
		if own != nil && decidedAt(own) >= record.ID {
			continue
		}
		copied, err := write(ctx, privacy.ForUser(user), record.Right, record.Action, privacy.Details{Source: "claimed",
			IPAddress: deref(record.IPAddress), UserAgent: deref(record.UserAgent),
			Metadata: map[string]any{"anonymous_id": anonymousID, "claimed_record_id": record.ID}})
		if err != nil {
			return claimed, err
		}
		claimed = append(claimed, copied)
	}
	return claimed, nil
}

func decidedAt(r *Record) int64 {
	if deref(r.Source) == "claimed" && r.Metadata != nil {
		switch id := r.Metadata.V["claimed_record_id"].(type) {
		case float64:
			return int64(id)
		case int64:
			return id
		}
	}
	return r.ID
}

// ClaimVisitor carries the visitor's choices (from the Cookie) over to user after a login.
// Returns the records created; none without the cookie.
func ClaimVisitor(r *web.Request, user privacy.Subject) ([]Record, error) {
	id := r.CookieValue(Cookie)
	if id == "" {
		return nil, nil
	}
	return Claim(r, id, user)
}

// subject is who is asking: the logged-in user or the cookie's visitor; nil for neither.
func (p *Package) subject(r *web.Request) *privacy.ConsentSubject {
	if id := auth.ID(r); id != "" {
		s := privacy.ForUser(privacy.NewSubject(p.config.UserKind, id))
		return &s
	}
	if id := r.CookieValue(Cookie); id != "" {
		s := privacy.ForVisitor(id)
		return &s
	}
	return nil
}

// visitor is subject, or a new visitor whose id is returned second for the cookie.
func (p *Package) visitor(r *web.Request) (privacy.ConsentSubject, string) {
	if s := p.subject(r); s != nil {
		return *s, ""
	}
	id := rand.Text()
	return privacy.ForVisitor(id), id
}

func (p *Package) details(r *web.Request, source string) privacy.Details {
	details := privacy.Details{Source: source}
	if p.config.StoreRequest {
		details.IPAddress, details.UserAgent = r.IP(), r.UserAgent()
	}
	return details
}

func withVisitorCookie(res *web.Response, newID string) *web.Response {
	if newID == "" {
		return res
	}
	return res.WithCookie(&http.Cookie{Name: Cookie, Value: newID, Path: "/", MaxAge: int((400 * 24 * time.Hour).Seconds())})
}

func sendsGPC(r *web.Request) bool { return strings.TrimSpace(r.Header.Get("Sec-GPC")) == "1" }

// SaleAllowed is for ad pixels and data broker tags: false when the request carries a GPC signal
// or the user (or the cookie's visitor) opted out of sale and sharing.
func SaleAllowed(r *web.Request) (bool, error) {
	if sendsGPC(r) {
		return false, nil
	}
	return AllowsSaleOrSharing(r, From(r).subject(r))
}

// HonorGlobalPrivacyControl is middleware that records a Global Privacy Control signal
// (Sec-GPC: 1) once, as an opt-out of sale and sharing (source gpc) for the user or the visitor
// sending it. Install it yourself (laravel.Options.Middleware or a route's Middleware).
type HonorGlobalPrivacyControl struct{}

func (HonorGlobalPrivacyControl) Handle(r *web.Request, next web.Next) *web.Response {
	p := From(r)
	if !p.config.HonorGPC || !sendsGPC(r) {
		return next(r)
	}
	subject, newID := p.visitor(r)
	out, err := HasOptedOut(r, &subject, SaleSharing)
	if err == nil && !out {
		_, err = OptOut(r, subject, SaleSharing, p.details(r, "gpc"))
	}
	if err != nil {
		return web.Fail(err)
	}
	return withVisitorCookie(next(r), newID)
}

// Choice is what the "Do Not Sell or Share" / "Limit the Use" links post.
type Choice struct {
	Right    Right `json:"right"`
	OptedOut *bool `json:"opted_out"`
}

// RecordChoice handles POST {"right": "sale_sharing" | "limit_sensitive", "opted_out": bool}:
// records the user's or visitor's choice (source form) and answers 201 {"right", "action"}; 422
// for a bad body. A new visitor gets the Cookie.
func RecordChoice(r *web.Request) *web.Response {
	choice, err := r.JSON[Choice]()
	if err != nil || (choice.Right != SaleSharing && choice.Right != LimitSensitive) || choice.OptedOut == nil {
		return web.JSON(map[string]string{"message": `Send {"right": "sale_sharing" | "limit_sensitive", "opted_out": bool}.`}).
			WithStatus(http.StatusUnprocessableEntity)
	}
	p := From(r)
	subject, newID := p.visitor(r)
	record := OptIn
	if *choice.OptedOut {
		record = OptOut
	}
	saved, err := record(r, subject, choice.Right, p.details(r, "form"))
	if err != nil {
		return web.Fail(err)
	}
	res := web.JSON(map[string]any{"right": saved.Right, "action": saved.Action}).WithStatus(http.StatusCreated)
	return withVisitorCookie(res, newID)
}

// Migrations creates ccpa_opt_outs; Register adds it.
var Migrations = []db.Migration{{Name: "2026_12_07_000000_create_ccpa_opt_outs_table", Run: func(ctx context.Context) error {
	return schema.Create(ctx, "ccpa_opt_outs", func(t *schema.Blueprint) {
		t.ID()
		// String keys: subjects may use int, UUID or ULID keys.
		t.String("subject_type").Nullable()
		t.String("subject_id").Nullable()
		// Visitors without an account (cookie or browser signal).
		t.String("anonymous_id").Length(64).Nullable()
		t.String("right").Length(30)
		t.String("action").Length(10)
		t.String("source").Length(100).Nullable()
		t.String("ip_address").Length(45).Nullable()
		t.Text("user_agent").Nullable()
		t.JSON("metadata").Nullable()
		t.Timestamp("created_at")
		t.Index("subject_type", "subject_id", "right")
		t.Index("anonymous_id", "right")
	})
}}}

func opt(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
