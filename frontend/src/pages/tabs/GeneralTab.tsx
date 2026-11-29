import { useRef, useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";
import { Trash2 } from "lucide-react";
import { api, type Site } from "../../api";
import { Alert, Switch } from "../../components/ui";

export function GeneralTab({ site, onSaved }: { site: Site; onSaved: (s: Site) => void }) {
  const navigate = useNavigate();
  const [origin, setOrigin] = useState(site.origin_url);
  const [preserveHost, setPreserveHost] = useState(site.preserve_host);
  const [enabled, setEnabled] = useState(site.enabled);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ kind: "danger" | "info"; text: string } | null>(null);
  const confirmRef = useRef<HTMLDialogElement>(null);
  const [confirmText, setConfirmText] = useState("");

  const dirty = origin !== site.origin_url || preserveHost !== site.preserve_host || enabled !== site.enabled;

  async function save(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setMsg(null);
    try {
      const s = await api.updateSite(site.id, { origin_url: origin, preserve_host: preserveHost, enabled });
      onSaved(s);
      setMsg({ kind: "info", text: "تنظیمات ذخیره شد." });
    } catch (err) {
      setMsg({ kind: "danger", text: (err as Error).message });
    } finally {
      setBusy(false);
    }
  }

  async function remove() {
    setBusy(true);
    try {
      await api.deleteSite(site.id);
      navigate("/");
    } catch (err) {
      confirmRef.current?.close();
      setMsg({ kind: "danger", text: (err as Error).message });
      setBusy(false);
    }
  }

  return (
    <>
      <form className="card" onSubmit={save}>
        <div className="card-head">
          <div className="titles"><h2>سرور اصلی و وضعیت</h2></div>
        </div>
        <div className="card-pad stack">
          {msg && <Alert kind={msg.kind}>{msg.text}</Alert>}
          <div className="field">
            <label htmlFor="g-origin">آدرس سرور اصلی (Origin)</label>
            <input id="g-origin" className="input" dir="ltr" value={origin} onChange={(e) => setOrigin(e.target.value)} />
          </div>
        </div>
        <div className="rule-row">
          <div className="text">
            <strong>ارسال دامنه‌ی اصلی به سرور</strong>
            <span>هدر Host همان دامنه‌ی سایت فرستاده می‌شود. اگر سرور اصلی چند سایت روی یک IP دارد، این گزینه باید روشن باشد.</span>
          </div>
          <Switch checked={preserveHost} onChange={setPreserveHost} label="ارسال دامنه‌ی اصلی به سرور" />
        </div>
        <div className="rule-row">
          <div className="text">
            <strong>سایت فعال است</strong>
            <span>با خاموش کردن، سپر دیگر به درخواست‌های این دامنه پاسخ نمی‌دهد. پیش از خاموش کردن، DNS را به سرور اصلی برگردانید.</span>
          </div>
          <Switch checked={enabled} onChange={setEnabled} label="سایت فعال است" />
        </div>
        <div className="dialog-foot">
          <button className="btn btn-primary" disabled={!dirty || busy}>{busy ? "در حال ذخیره…" : "ذخیره‌ی تغییرات"}</button>
        </div>
      </form>

      <section className="card card-pad row" style={{ justifyContent: "space-between", borderColor: "var(--danger)" }}>
        <div className="stack" style={{ gap: 2 }}>
          <h2>حذف سایت</h2>
          <p className="muted" style={{ fontSize: 13 }}>سایت، قانون‌ها، رویدادها و آمارش برای همیشه پاک می‌شوند.</p>
        </div>
        <button type="button" className="btn btn-danger" onClick={() => { setConfirmText(""); confirmRef.current?.showModal(); }}>
          <Trash2 aria-hidden="true" />
          حذف سایت
        </button>
      </section>

      <dialog ref={confirmRef} aria-labelledby="del-title">
        <div className="dialog-body">
          <h2 id="del-title">حذف <bdi dir="ltr">{site.domain}</bdi>؟</h2>
          <p className="muted">
            این کار برگشت‌پذیر نیست. اگر DNS دامنه هنوز به سپر اشاره کند، سایت از دسترس خارج می‌شود. برای تأیید، نام دامنه را بنویسید.
          </p>
          <div className="field">
            <label htmlFor="del-confirm">نام دامنه</label>
            <input id="del-confirm" className="input" dir="ltr" value={confirmText} onChange={(e) => setConfirmText(e.target.value)} autoComplete="off" />
          </div>
        </div>
        <div className="dialog-foot">
          <button className="btn" onClick={() => confirmRef.current?.close()}>انصراف</button>
          <button className="btn btn-danger" disabled={busy || confirmText.trim().toLowerCase() !== site.domain} onClick={remove}>
            حذف برای همیشه
          </button>
        </div>
      </dialog>
    </>
  );
}
