import { useRef, useState, type FormEvent, type RefObject } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Globe, Plus } from "lucide-react";
import { api, type Site } from "../api";
import { fmtDateTime } from "../format";
import { Alert, Empty, Skeleton, useAsync } from "../components/ui";

export function SiteStatus({ site }: { site: Site }) {
  if (!site.verified) return <span className="badge badge-warn">در انتظار تأیید دامنه</span>;
  if (!site.enabled) return <span className="badge badge-neutral">غیرفعال</span>;
  if (site.settings.mode === "monitor") return <span className="badge badge-warn">فقط پایش</span>;
  return <span className="badge badge-ok">محافظت فعال</span>;
}

function activeRules(site: Site) {
  const s = site.settings;
  return [
    s.block_sqli, s.block_xss, s.block_path_traversal, s.block_command_injection, s.block_bad_bots,
    s.block_sensitive_files, s.rate_limit.enabled, s.protected_paths.enabled, s.security_headers,
    s.hsts, s.force_https, s.hide_server_headers, s.ip_blocklist.length > 0,
  ].filter(Boolean).length;
}

export function SitesPage() {
  const { data: sites, error, loading } = useAsync(() => api.sites(), []);
  const dialog = useRef<HTMLDialogElement>(null);

  const addButton = (
    <button className="btn btn-primary" onClick={() => dialog.current?.showModal()}>
      <Plus aria-hidden="true" />
      افزودن سایت
    </button>
  );

  return (
    <>
      <div className="page-head">
        <div className="titles">
          <h1>سایت‌های من</h1>
          <p className="muted">هر سایتی که اینجا اضافه کنید، ترافیکش از سپر رد می‌شود و قوانین امنیتی‌اش اعمال می‌شود.</p>
        </div>
        {sites && sites.length > 0 && addButton}
      </div>

      {error && <Alert kind="danger">{error}</Alert>}

      {loading && (
        <div className="site-grid">
          {[0, 1, 2].map((i) => <Skeleton key={i} h={150} />)}
        </div>
      )}

      {sites && sites.length === 0 && (
        <div className="card">
          <Empty
            icon={<Globe />}
            title="هنوز سایتی اضافه نکرده‌اید"
            text="دامنه‌ی سایت و آدرس سرور اصلی‌اش را وارد کنید. بعد با تغییر DNS، ترافیک سایت از سپر عبور می‌کند."
            action={addButton}
          />
        </div>
      )}

      {sites && sites.length > 0 && (
        <div className="site-grid">
          {sites.map((s) => (
            <Link key={s.id} to={`/sites/${s.id}`} className="card site-card">
              <div className="row" style={{ justifyContent: "space-between" }}>
                <SiteStatus site={s} />
              </div>
              <bdi className="domain ltr" dir="ltr">{s.domain}</bdi>
              <div className="meta">
                <span>{activeRules(s).toLocaleString("fa-IR")} قانون فعال</span>
                <span>{fmtDateTime(s.created_at)}</span>
              </div>
            </Link>
          ))}
        </div>
      )}

      <AddSiteDialog dialogRef={dialog} />
    </>
  );
}

function AddSiteDialog({ dialogRef: ref }: { dialogRef: RefObject<HTMLDialogElement> }) {
  const navigate = useNavigate();
  const [domain, setDomain] = useState("");
  const [origin, setOrigin] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const site = await api.createSite(domain, origin);
      ref.current?.close();
      navigate(`/sites/${site.id}?tab=dns`);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <dialog ref={ref} aria-labelledby="add-title" onClose={() => setError(null)}>
      <form onSubmit={submit}>
        <div className="dialog-body">
          <div style={{ display: "grid", gap: 4 }}>
            <h2 id="add-title">افزودن سایت</h2>
            <p className="muted" style={{ fontSize: 13 }}>قانون‌های امنیتی پایه به‌طور پیش‌فرض روشن می‌شوند و بعداً قابل تغییرند.</p>
          </div>
          {error && <Alert kind="danger">{error}</Alert>}
          <div className="field">
            <label htmlFor="domain">دامنه‌ی سایت</label>
            <input id="domain" className="input" dir="ltr" placeholder="example.com" required
              value={domain} onChange={(e) => setDomain(e.target.value)} autoComplete="off" />
          </div>
          <div className="field">
            <label htmlFor="origin">آدرس سرور اصلی (Origin)</label>
            <input id="origin" className="input" dir="ltr" placeholder="http://203.0.113.10" required
              value={origin} onChange={(e) => setOrigin(e.target.value)} autoComplete="off" aria-describedby="origin-hint" />
            <span id="origin-hint" className="hint">
              IP یا آدرسی که سایت الان واقعاً روی آن اجرا می‌شود. سپر درخواست‌های سالم را به این آدرس می‌فرستد.
            </span>
          </div>
        </div>
        <div className="dialog-foot">
          <button type="button" className="btn" onClick={() => ref.current?.close()}>انصراف</button>
          <button className="btn btn-primary" disabled={busy}>{busy ? "در حال افزودن…" : "افزودن سایت"}</button>
        </div>
      </form>
    </dialog>
  );
}
