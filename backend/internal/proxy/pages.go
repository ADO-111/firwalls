package proxy

import (
	"html/template"
	"net/http"
)

type pageKind int

const (
	pageBlocked pageKind = iota
	pageNotConfigured
	pageOriginDown
	pageLoop
)

type pageText struct {
	TitleFa, BodyFa, TitleEn, BodyEn string
}

var pageTexts = map[pageKind]pageText{
	pageBlocked: {
		"دسترسی مسدود شد", "این درخواست توسط دیوار امنیتی سایت مسدود شد. اگر فکر می‌کنید اشتباهی رخ داده، شناسه‌ی زیر را برای مدیر سایت بفرستید.",
		"Access blocked", "This request was blocked by the site's security firewall. If you think this is a mistake, send the ID below to the site owner.",
	},
	pageNotConfigured: {
		"سایت پیدا نشد", "این دامنه هنوز در سپر فعال نشده است.",
		"Site not found", "This domain is not active on Separ yet.",
	},
	pageOriginDown: {
		"سرور سایت پاسخ نمی‌دهد", "سپر نتوانست به سرور اصلی سایت وصل شود. چند دقیقه‌ی دیگر دوباره امتحان کنید.",
		"Origin unreachable", "Separ could not reach the site's server. Please try again in a few minutes.",
	},
	pageLoop: {
		"پیکربندی اشتباه", "آدرس سرور اصلی این سایت دوباره به خود سپر اشاره می‌کند.",
		"Misconfiguration", "The site's origin address points back to Separ.",
	},
}

var pageTmpl = template.Must(template.New("page").Parse(`<!doctype html>
<html lang="fa" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex">
<title>{{.Status}} · {{.TitleFa}}</title>
<style>
:root{color-scheme:light dark;--bg:#f6f7f6;--fg:#17201d;--muted:#5b6762;--card:#fff;--line:#dfe4e1;--accent:#0b6b57}
@media (prefers-color-scheme:dark){:root{--bg:#0f1412;--fg:#e8eeeb;--muted:#9aa8a2;--card:#161d1a;--line:#26302c;--accent:#4cc3a3}}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--fg);
font-family:Vazirmatn,Tahoma,system-ui,sans-serif;line-height:1.8;padding:24px}
main{max-width:560px;width:100%;background:var(--card);border:1px solid var(--line);border-radius:16px;padding:32px}
.code{font-size:14px;color:var(--accent);font-weight:700}
h1{margin:4px 0 8px;font-size:24px;line-height:1.5}p{margin:0 0 12px;color:var(--muted)}
.en{direction:ltr;text-align:left;border-top:1px solid var(--line);margin-top:20px;padding-top:16px;font-family:system-ui,sans-serif;line-height:1.6}
.en h2{font-size:16px;margin:0 0 4px}.ray{font-family:ui-monospace,monospace;font-size:13px;color:var(--fg)}
</style></head><body><main>
<div class="code">{{.Status}}</div>
<h1>{{.TitleFa}}</h1><p>{{.BodyFa}}</p>
{{if .Ray}}<p>شناسه‌ی درخواست: <bdi class="ray">{{.Ray}}</bdi></p>{{end}}
<div class="en" lang="en"><h2>{{.TitleEn}}</h2><p>{{.BodyEn}}</p>
{{if .Ray}}<p>Request ID: <span class="ray">{{.Ray}}</span></p>{{end}}</div>
</main></body></html>`))

func renderPage(w http.ResponseWriter, status int, kind pageKind, ray string) {
	t := pageTexts[kind]
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = pageTmpl.Execute(w, struct { // a write error means the client left
		pageText
		Status int
		Ray    string
	}{t, status, ray})
}
