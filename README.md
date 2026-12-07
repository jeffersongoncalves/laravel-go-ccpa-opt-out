![Laravel Go CCPA Opt-Out](banners/laravel-go-ccpa-opt-out.png)

# Laravel Go CCPA Opt-Out

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-go-ccpa-opt-out?style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-ccpa-opt-out/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-go-ccpa-opt-out/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-ccpa-opt-out/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-go-ccpa-opt-out?style=flat-square)](LICENSE.md)

CCPA/CPRA opt-outs for [Laravel for Go](https://go.laravel.com): an append-only ledger of the consumer's "Do Not Sell or Share" (Cal. Civ. Code §1798.120) and "Limit the Use of My Sensitive Personal Information" (§1798.121) choices, for users and anonymous visitors; Global Privacy Control as a valid opt-out (CCPA Regulations §7025); the 12-month wait before asking to opt back in (§1798.135(c)(4)); an optional `POST` endpoint and claiming a visitor's choices on login.

Go port of [jeffersongoncalves/laravel-ccpa-opt-out](https://github.com/jeffersongoncalves/laravel-ccpa-opt-out).

> Laravel for Go is in beta (0.x). This module follows it and may break with it until 1.0.

## Installation

```bash
go get github.com/jeffersongoncalves/laravel-go-ccpa-opt-out
```

```go
import (
	"github.com/jeffersongoncalves/laravel-go-ccpa-opt-out"
	"github.com/jeffersongoncalves/laravel-go-privacy"
)

laravel.Options{
	Packages: []laravel.Package{ccpaoptout.New()},
	Middleware: func(m *laravel.Middleware, _ *config.Config) {
		m.Web.Append(ccpaoptout.HonorGlobalPrivacyControl{}) // Sec-GPC: 1 = opt-out of sale and sharing
	},
}
```

| Env | Default | |
|---|---|---|
| `CCPA_OPT_OUT_ROUTE` | empty (no endpoint) | Path of the `POST` endpoint (web group, named `ccpa-opt-out.store`) |
| `CCPA_OPT_OUT_HONOR_GPC` | `true` | Record a `Sec-GPC: 1` signal as an opt-out of sale and sharing |
| `CCPA_OPT_OUT_REASK_AFTER_MONTHS` | `12` | Wait before asking to opt back in (§1798.135(c)(4)) |
| `CCPA_OPT_OUT_STORE_REQUEST` | `true` | Keep the IP address and user agent of endpoint and GPC records |

`ccpaoptout.New(func(cfg *ccpaoptout.Config){ cfg.UserKind = "Customer" })` sets the subject kind recorded for logged-in users (default `User`; the id is `auth.ID`). The `ccpa_opt_outs` migration is registered by the package.

## Usage

The "Do Not Sell or Share" and "Limit the Use" links post JSON:

```js
fetch('/ccpa/opt-out', {method: 'POST', headers: {'Content-Type': 'application/json'},
  body: JSON.stringify({right: 'sale_sharing', opted_out: true})})
// 201 {"right": "sale_sharing", "action": "opted_out"}
```

A visitor gets an anonymous id in the `ccpa_opt_out_id` cookie. In your code:

```go
ann := privacy.ForUser(privacy.NewSubject("User", user.ID))

ccpaoptout.OptOut(ctx, ann, ccpaoptout.SaleSharing, privacy.Details{Source: "settings"})
ccpaoptout.AllowsSaleOrSharing(ctx, &ann)          // false
ccpaoptout.AllowsSensitiveUse(ctx, &ann)           // true
ccpaoptout.CanAskToOptIn(ctx, ann, ccpaoptout.SaleSharing) // false for 12 months
ccpaoptout.OptIn(ctx, ann, ccpaoptout.SaleSharing, privacy.Details{}) // the consumer's own choice
ccpaoptout.History(ctx, ann, "")                   // every choice, oldest first

ccpaoptout.SaleAllowed(r)  // ad pixels, data broker tags: false with GPC or an opt-out
ccpaoptout.ClaimVisitor(r, privacy.NewSubject("User", user.ID)) // after a login
```

A bad body answers `422`; other errors come back as `error`. Records can't be changed (only `ip_address` and `user_agent`, to deidentify) or deleted. Differences from the PHP package: no Blade directive or events, the middleware isn't installed for you, and claiming on login is a call (`ClaimVisitor`).

## Testing

```bash
go test ./...
```

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
