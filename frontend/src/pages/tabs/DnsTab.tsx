import { useState } from "react";
import { CheckCircle2, Copy } from "lucide-react";
import { api, type Site } from "../../api";
import { Alert, useAsync } from "../../components/ui";

function CopyButton({ value, label }: { value: string; label: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      className="btn btn-ghost"
      aria-label={`کپی ${label}`}
      onClick={async () => {
        await navigator.clipboard.writeText(value);
        setDone(true);
        setTimeout(() => setDone(false), 1500);
      }}
    >
      {done ? <CheckCircle2 aria-hidden="true" /> : <Copy aria-hidden="true" />}
      {done ? "کپی شد" : "کپی"}
    </button>
  );
}

function Record({ type, name, value }: { type: string; name: string; value: string }) {
  return (
    <div className="record-group">
      <div className="record">
        <span className="k">نوع</span>
        <span className="v">{type}</span>
        <span />
      </div>
      <div className="record">
        <span className="k">نام (Host)</span>
        <span className="v">{name}</span>
        <CopyButton value={name} label="نام" />
      </div>
      <div className="record">
        <span className="k">مقدار</span>
        <span className="v">{value}</span>
        <CopyButton value={value} label="مقدار" />
      </div>
    </div>
  );
}

export function DnsTab({ site, onVerified }: { site: Site; onVerified: (s: Site) => void }) {
  const { data: meta } = useAsync(() => api.meta(), []);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function verify() {
    setBusy(true);
    setError(null);
    try {
      onVerified(await api.verify(site.id));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const proxyHost = meta?.proxy_host ?? "…";
  const pointType = /^[\d.]+$|:/.test(proxyHost) ? "A" : "CNAME";

  return (
    <section className="card card-pad stack" style={{ gap: 24 }}>
      <div className="stack" style={{ gap: 4 }}>
        <h2>اتصال دامنه به سپر</h2>
        <p className="muted">این دو مرحله را در پنل DNS دامنه‌تان (ثبت‌کننده‌ی دامنه یا سرویس DNS) انجام دهید.</p>
      </div>

      <ol className="steps">
        <li className="stack">
          <div>
            <h3>تأیید مالکیت دامنه</h3>
            <p className="muted" style={{ fontSize: 13 }}>
              این رکورد ثابت می‌کند دامنه مال شماست تا کس دیگری نتواند ترافیک آن را در دست بگیرد.
            </p>
          </div>
          {site.verified ? (
            <Alert kind="info">دامنه تأیید شده است.</Alert>
          ) : (
            <>
              <Record type="TXT" name={site.verify_record} value={site.verify_value} />
              {error && <Alert kind="danger">{error}</Alert>}
              <div>
                <button className="btn btn-primary" onClick={verify} disabled={busy}>
                  {busy ? "در حال بررسی DNS…" : "بررسی و تأیید دامنه"}
                </button>
              </div>
            </>
          )}
        </li>

        <li className="stack">
          <div>
            <h3>هدایت ترافیک به سپر</h3>
            <p className="muted" style={{ fontSize: 13 }}>
              رکورد اصلی دامنه را به آدرس سپر تغییر دهید. از این به بعد بازدیدکننده‌ها اول به سپر می‌رسند و درخواست‌های سالم به سرور
              اصلی شما (<bdi dir="ltr" className="mono">{site.origin_url}</bdi>) فرستاده می‌شوند.
            </p>
          </div>
          <Record type={pointType} name={site.domain} value={proxyHost} />
          <Record type={pointType} name={`www.${site.domain}`} value={proxyHost} />
          <Alert kind="warn">
            بعد از این تغییر، IP سرور اصلی را در جای دیگری منتشر نکنید و در فایروال سرور فقط به IP سپر اجازه‌ی اتصال بدهید؛ وگرنه
            مهاجم می‌تواند سپر را دور بزند.
          </Alert>
        </li>
      </ol>
    </section>
  );
}
