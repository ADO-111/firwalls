import { useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Activity, Lock, ShieldCheck, SlidersHorizontal } from "lucide-react";
import { api } from "../api";
import { useAuth } from "../auth";
import { Brand } from "../components/Shell";
import { Alert } from "../components/ui";

export function AuthPage({ mode }: { mode: "login" | "register" }) {
  const isLogin = mode === "login";
  const { setUser } = useAuth();
  const navigate = useNavigate();
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (!isLogin && password.length < 10) {
      setError("رمز عبور باید دست‌کم ۱۰ کاراکتر باشد.");
      return;
    }
    setBusy(true);
    try {
      const u = isLogin ? await api.login(email, password) : await api.register(name, email, password);
      setUser(u);
      navigate("/");
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="auth">
      <div className="auth-form">
        <form onSubmit={submit} noValidate>
          <Brand />
          <div style={{ display: "grid", gap: 4 }}>
            <h1>{isLogin ? "ورود به پنل" : "ساخت حساب"}</h1>
            <p className="muted">
              {isLogin ? "برای مدیریت امنیت سایت‌هایتان وارد شوید." : "چند ثانیه طول می‌کشد؛ بعد اولین سایتتان را اضافه کنید."}
            </p>
          </div>

          {error && <Alert kind="danger">{error}</Alert>}

          {!isLogin && (
            <div className="field">
              <label htmlFor="name">نام</label>
              <input id="name" className="input" value={name} onChange={(e) => setName(e.target.value)} autoComplete="name" />
            </div>
          )}
          <div className="field">
            <label htmlFor="email">ایمیل</label>
            <input
              id="email"
              className="input"
              type="email"
              dir="ltr"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              autoComplete="email"
            />
          </div>
          <div className="field">
            <label htmlFor="password">رمز عبور</label>
            <input
              id="password"
              className="input"
              type="password"
              dir="ltr"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete={isLogin ? "current-password" : "new-password"}
              aria-describedby={isLogin ? undefined : "pw-hint"}
            />
            {!isLogin && <span id="pw-hint" className="hint">دست‌کم ۱۰ کاراکتر.</span>}
          </div>

          <button className="btn btn-primary btn-block" disabled={busy}>
            {busy ? "لطفاً صبر کنید…" : isLogin ? "ورود" : "ساخت حساب"}
          </button>

          <p className="muted" style={{ fontSize: 13 }}>
            {isLogin ? (
              <>حساب ندارید؟ <Link to="/register">ساخت حساب</Link></>
            ) : (
              <>حساب دارید؟ <Link to="/login">ورود</Link></>
            )}
          </p>
        </form>
      </div>

      <aside className="auth-side">
        <h2>دیوار امنیتی سایت شما، بدون دست زدن به کد</h2>
        <ul>
          <li><ShieldCheck aria-hidden="true" /><span>مسدود کردن حمله‌های رایج مثل تزریق SQL، XSS و پیمایش مسیر</span></li>
          <li><SlidersHorizontal aria-hidden="true" /><span>هر قانون را جداگانه روشن یا خاموش کنید، یا اول فقط در حالت پایش امتحانش کنید</span></li>
          <li><Lock aria-hidden="true" /><span>محدود کردن صفحه‌ی مدیریت به IPهای خودتان و محدودیت تعداد درخواست</span></li>
          <li><Activity aria-hidden="true" /><span>دیدن هر درخواست مسدودشده با دلیل و زمانش</span></li>
        </ul>
      </aside>
    </div>
  );
}
