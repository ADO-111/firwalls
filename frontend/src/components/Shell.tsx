import type { ReactNode } from "react";
import { NavLink, useNavigate } from "react-router-dom";
import { Globe, LogOut, ShieldCheck } from "lucide-react";
import { api } from "../api";
import { useAuth } from "../auth";

export function Brand() {
  return (
    <NavLink to="/" className="brand" aria-label="سپر، صفحه‌ی اصلی">
      <span className="brand-mark" aria-hidden="true">
        <ShieldCheck />
      </span>
      سپر
    </NavLink>
  );
}

export function Shell({ children }: { children: ReactNode }) {
  const { user, setUser } = useAuth();
  const navigate = useNavigate();

  async function logout() {
    try {
      await api.logout();
    } finally {
      setUser(null);
      navigate("/login");
    }
  }

  return (
    <div className="shell">
      <aside className="sidebar">
        <Brand />
        <nav className="nav" aria-label="منوی اصلی">
          <NavLink to="/" end>
            <Globe aria-hidden="true" />
            سایت‌های من
          </NavLink>
        </nav>
        <div className="sidebar-foot">
          <div className="user-chip">
            <span>{user?.name || "کاربر"}</span>
            <span className="subtle ltr" lang="en">{user?.email}</span>
          </div>
          <button className="btn btn-ghost" onClick={logout} style={{ justifyContent: "flex-start", paddingInline: 8 }}>
            <LogOut aria-hidden="true" />
            خروج از حساب
          </button>
        </div>
      </aside>
      <header className="topbar">
        <Brand />
        <button className="btn btn-ghost" onClick={logout} aria-label="خروج از حساب">
          <LogOut aria-hidden="true" />
        </button>
      </header>
      <main className="main">
        <div className="container">{children}</div>
      </main>
    </div>
  );
}
