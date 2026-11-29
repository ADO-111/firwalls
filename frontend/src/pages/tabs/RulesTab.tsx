import { useEffect, useMemo, useState, type ReactNode } from "react";
import { api, type Settings, type Site } from "../../api";
import { toLatinDigits } from "../../format";
import { Alert, Switch } from "../../components/ui";

type BoolKey = {
  [K in keyof Settings]: Settings[K] extends boolean ? K : never;
}[keyof Settings];

const attackRules: { key: BoolKey; title: string; text: string }[] = [
  { key: "block_sqli", title: "جلوگیری از تزریق SQL", text: "درخواست‌هایی که می‌خواهند با دستورهای SQL به پایگاه داده نفوذ کنند مسدود می‌شوند." },
  { key: "block_xss", title: "جلوگیری از XSS", text: "جلوی تزریق اسکریپت مخرب در فرم‌ها و آدرس‌ها را می‌گیرد." },
  { key: "block_path_traversal", title: "جلوگیری از پیمایش مسیر", text: "تلاش برای خواندن فایل‌های سرور با الگوهایی مثل ‎../‎ را مسدود می‌کند." },
  { key: "block_command_injection", title: "جلوگیری از تزریق فرمان", text: "اجرای دستورهای سیستم‌عامل و الگوهایی مثل Log4Shell را مسدود می‌کند." },
];

const accessRules: { key: BoolKey; title: string; text: string }[] = [
  { key: "block_bad_bots", title: "مسدود کردن ربات‌های اسکنر", text: "ابزارهای شناخته‌شده‌ی حمله و اسکن مثل sqlmap، nikto و nuclei را راه نمی‌دهد." },
  { key: "block_sensitive_files", title: "محافظت از فایل‌های حساس", text: "دسترسی به ‎.env، ‎.git، فایل‌های پشتیبان و ‎.sql را می‌بندد." },
];

const headerRules: { key: BoolKey; title: string; text: string }[] = [
  { key: "security_headers", title: "هدرهای امنیتی", text: "هدرهایی مثل X-Frame-Options و X-Content-Type-Options را به پاسخ‌ها اضافه می‌کند. هدرهایی که خود سایت تنظیم کرده دست نمی‌خورند." },
  { key: "hide_server_headers", title: "پنهان کردن اطلاعات سرور", text: "هدرهای Server و X-Powered-By را حذف می‌کند تا نسخه‌ی نرم‌افزارها لو نرود." },
  { key: "force_https", title: "اجبار به HTTPS", text: "بازدیدهای HTTP را به نسخه‌ی HTTPS منتقل می‌کند. فقط وقتی روشن کنید که SSL سایت کار می‌کند." },
  { key: "hsts", title: "HSTS", text: "به مرورگر می‌گوید تا یک سال فقط با HTTPS وصل شود. خاموش کردنش اثر فوری ندارد، پس با احتیاط روشن کنید." },
];

const lines = (v: string[]) => v.join("\n");
const parseLines = (v: string) => v.split(/[\n,]+/).map((x) => toLatinDigits(x.trim())).filter(Boolean);

export function RulesTab({ site, onSaved }: { site: Site; onSaved: (s: Site) => void }) {
  const [s, setS] = useState<Settings>(site.settings);
  // Text areas keep raw text while typing; parsed on save.
  const [blockText, setBlockText] = useState(lines(site.settings.ip_blocklist));
  const [allowText, setAllowText] = useState(lines(site.settings.ip_allowlist));
  const [pathsText, setPathsText] = useState(lines(site.settings.protected_paths.paths));
  const [pathIpsText, setPathIpsText] = useState(lines(site.settings.protected_paths.allowed_ips));
  const [rpmText, setRpmText] = useState(String(site.settings.rate_limit.requests_per_minute));
  const [bodyText, setBodyText] = useState(String(Math.round(site.settings.max_body_kb / 1024)));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);

  const next = useMemo<Settings>(() => ({
    ...s,
    ip_blocklist: parseLines(blockText),
    ip_allowlist: parseLines(allowText),
    protected_paths: { ...s.protected_paths, paths: parseLines(pathsText), allowed_ips: parseLines(pathIpsText) },
    rate_limit: { ...s.rate_limit, requests_per_minute: Number(toLatinDigits(rpmText)) || 0 },
    max_body_kb: (Number(toLatinDigits(bodyText)) || 0) * 1024,
  }), [s, blockText, allowText, pathsText, pathIpsText, rpmText, bodyText]);

  const dirty = JSON.stringify(next) !== JSON.stringify(site.settings);
  useEffect(() => { if (dirty) setSaved(false); }, [dirty]);

  const set = <K extends keyof Settings>(k: K, v: Settings[K]) => setS((p) => ({ ...p, [k]: v }));
  const toggle = (k: BoolKey) => (v: boolean) => set(k, v);

  const rpmInvalid = next.rate_limit.requests_per_minute < 10 || next.rate_limit.requests_per_minute > 100000;
  const bodyInvalid = next.max_body_kb < 1024 || next.max_body_kb > 100 * 1024; // 1–100 MB, stored in KB
  const lockedOut = next.protected_paths.enabled && next.protected_paths.allowed_ips.length === 0;

  async function save() {
    if (rpmInvalid || bodyInvalid) {
      setError("مقدارهای مشخص‌شده با رنگ قرمز را اصلاح کنید.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const updated = await api.saveSettings(site.id, next);
      onSaved(updated);
      setS(updated.settings);
      setSaved(true);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function reset() {
    const o = site.settings;
    setS(o);
    setBlockText(lines(o.ip_blocklist));
    setAllowText(lines(o.ip_allowlist));
    setPathsText(lines(o.protected_paths.paths));
    setPathIpsText(lines(o.protected_paths.allowed_ips));
    setRpmText(String(o.rate_limit.requests_per_minute));
    setBodyText(String(Math.round(o.max_body_kb / 1024)));
    setError(null);
  }

  return (
    <>
      <section className="card">
        <div className="card-head">
          <div className="titles">
            <h2>حالت حفاظت</h2>
            <p>قانون‌های جدید را اول در حالت «فقط پایش» امتحان کنید تا مطمئن شوید بازدیدکننده‌ی واقعی مسدود نمی‌شود.</p>
          </div>
        </div>
        <div className="card-pad stack">
          <div className="segmented" role="group" aria-label="حالت حفاظت">
            <button type="button" aria-pressed={s.mode === "block"} onClick={() => set("mode", "block")}>مسدودسازی</button>
            <button type="button" aria-pressed={s.mode === "monitor"} onClick={() => set("mode", "monitor")}>فقط پایش</button>
          </div>
          {s.mode === "monitor" && (
            <Alert kind="warn">در حالت پایش، حمله‌ها فقط ثبت می‌شوند و به سایت می‌رسند.</Alert>
          )}
        </div>
      </section>

      <RuleCard title="فیلتر حمله‌ها" text="بررسی آدرس، پارامترها و بدنه‌ی درخواست‌ها برای الگوهای حمله‌ی رایج.">
        {attackRules.map((r) => <RuleRow key={r.key} title={r.title} text={r.text} checked={s[r.key]} onChange={toggle(r.key)} />)}
      </RuleCard>

      <RuleCard title="ربات‌ها و فایل‌ها">
        {accessRules.map((r) => <RuleRow key={r.key} title={r.title} text={r.text} checked={s[r.key]} onChange={toggle(r.key)} />)}
      </RuleCard>

      <RuleCard title="محدودیت‌ها">
        <RuleRow
          id="rl"
          title="محدودیت تعداد درخواست"
          text="اگر یک IP در یک دقیقه بیش از حد مجاز درخواست بفرستد، تا پایان آن دقیقه مسدود می‌شود. جلوی حمله‌ی brute-force و فشار ربات‌ها را می‌گیرد."
          checked={s.rate_limit.enabled}
          onChange={(v) => set("rate_limit", { ...s.rate_limit, enabled: v })}
        />
        {s.rate_limit.enabled && (
          <div className="rule-extra">
            <NumberField id="rpm" label="حداکثر درخواست در دقیقه برای هر IP" value={rpmText} onChange={setRpmText}
              invalid={rpmInvalid} hint="بین ۱۰ تا ۱۰۰٬۰۰۰. برای سایت‌های معمولی ۳۰۰ مناسب است." />
          </div>
        )}
        <div className="rule-row" style={{ display: "block" }}>
          <NumberField id="body" label="حداکثر حجم هر درخواست (مگابایت)" value={bodyText} onChange={setBodyText}
            invalid={bodyInvalid} hint="درخواست‌های بزرگ‌تر رد می‌شوند. اگر سایت آپلود فایل بزرگ دارد، این عدد را بیشتر کنید." />
        </div>
      </RuleCard>

      <RuleCard title="کنترل دسترسی با IP" text="هر IP یا بازه (CIDR) را در یک خط بنویسید؛ مثلاً ‎203.0.113.5‎ یا ‎10.0.0.0/8‎.">
        <div className="rule-row" style={{ display: "grid", gap: 16, gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 280px), 1fr))" }}>
          <ListField id="block" label="IPهای مسدود" value={blockText} onChange={setBlockText}
            hint="این IPها به هیچ بخشی از سایت دسترسی ندارند." />
          <ListField id="allow" label="IPهای مورد اعتماد" value={allowText} onChange={setAllowText}
            hint="این IPها از همه‌ی قانون‌ها معاف‌اند؛ مثلاً IP دفتر یا سرور مانیتورینگ." />
        </div>
        <RuleRow
          id="pp"
          title="محافظت از مسیرهای مدیریتی"
          text="مسیرهای زیر فقط از IPهای مجاز باز می‌شوند و بقیه خطای ۴۰۳ می‌گیرند."
          checked={s.protected_paths.enabled}
          onChange={(v) => set("protected_paths", { ...s.protected_paths, enabled: v })}
        />
        {s.protected_paths.enabled && (
          <div className="rule-extra">
            <div style={{ display: "grid", gap: 16, gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 280px), 1fr))" }}>
              <ListField id="paths" label="مسیرها" value={pathsText} onChange={setPathsText} hint="مثلاً ‎/admin‎ یا ‎/wp-admin‎؛ زیرمسیرها هم شامل می‌شوند." />
              <ListField id="pathips" label="IPهای مجاز برای این مسیرها" value={pathIpsText} onChange={setPathIpsText} />
            </div>
            {lockedOut && <Alert kind="warn">هیچ IP مجازی وارد نکرده‌اید؛ این مسیرها برای همه، از جمله خودتان، بسته می‌شوند.</Alert>}
          </div>
        )}
      </RuleCard>

      <RuleCard title="هدرها و HTTPS">
        {headerRules.map((r) => <RuleRow key={r.key} title={r.title} text={r.text} checked={s[r.key]} onChange={toggle(r.key)} />)}
      </RuleCard>

      {(dirty || saved || error) && (
        <div className="savebar" role="region" aria-label="ذخیره‌ی تغییرات">
          <div style={{ minWidth: 0 }}>
            {error ? <span style={{ color: "var(--danger-strong)" }}>{error}</span>
              : dirty ? <span className="muted">تغییرات ذخیره نشده دارید.</span>
              : <span style={{ color: "var(--success-strong)" }}>ذخیره شد. قوانین جدید تا چند ثانیه‌ی دیگر اعمال می‌شوند.</span>}
          </div>
          {dirty && (
            <div className="row">
              <button className="btn" onClick={reset} disabled={busy}>لغو تغییرات</button>
              <button className="btn btn-primary" onClick={save} disabled={busy}>{busy ? "در حال ذخیره…" : "ذخیره‌ی تغییرات"}</button>
            </div>
          )}
        </div>
      )}
    </>
  );
}

function RuleCard({ title, text, children }: { title: string; text?: string; children: ReactNode }) {
  return (
    <section className="card">
      <div className="card-head">
        <div className="titles">
          <h2>{title}</h2>
          {text && <p>{text}</p>}
        </div>
      </div>
      {children}
    </section>
  );
}

function RuleRow(p: { id?: string; title: string; text: string; checked: boolean; onChange: (v: boolean) => void }) {
  const id = p.id ?? p.title;
  return (
    <div className="rule-row">
      <div className="text">
        <strong id={`${id}-t`}>{p.title}</strong>
        <span>{p.text}</span>
      </div>
      <Switch checked={p.checked} onChange={p.onChange} label={p.title} />
    </div>
  );
}

function NumberField(p: { id: string; label: string; value: string; onChange: (v: string) => void; invalid: boolean; hint: string }) {
  return (
    <div className="field">
      <label htmlFor={p.id}>{p.label}</label>
      <input id={p.id} className="input input-num num" inputMode="numeric" dir="ltr" value={p.value}
        onChange={(e) => p.onChange(e.target.value)} aria-invalid={p.invalid} aria-describedby={`${p.id}-h`} />
      <span id={`${p.id}-h`} className={p.invalid ? "error" : "hint"}>{p.hint}</span>
    </div>
  );
}

function ListField(p: { id: string; label: string; value: string; onChange: (v: string) => void; hint?: string }) {
  return (
    <div className="field">
      <label htmlFor={p.id}>{p.label}</label>
      <textarea id={p.id} className="textarea" dir="ltr" spellCheck={false} value={p.value}
        onChange={(e) => p.onChange(e.target.value)} aria-describedby={p.hint ? `${p.id}-h` : undefined} />
      {p.hint && <span id={`${p.id}-h`} className="hint">{p.hint}</span>}
    </div>
  );
}
