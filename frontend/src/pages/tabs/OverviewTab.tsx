import { api, type Count, type Site } from "../../api";
import { fmtDay, fmtNum, ruleLabel } from "../../format";
import { Alert, Skeleton, useAsync } from "../../components/ui";

export function OverviewTab({ site }: { site: Site }) {
  const { data, error, loading } = useAsync(() => api.stats(site.id, 14), [site.id]);

  if (error) return <Alert kind="danger">{error}</Alert>;
  if (loading || !data) {
    return (
      <>
        <div className="stat-grid">{[0, 1, 2].map((i) => <Skeleton key={i} h={96} />)}</div>
        <Skeleton h={260} />
      </>
    );
  }

  const total = data.days.reduce((a, d) => a + d.requests, 0);
  const blocked = data.days.reduce((a, d) => a + d.blocked, 0);
  const rate = total ? (blocked / total) * 100 : 0;
  const max = Math.max(1, ...data.days.map((d) => d.requests));

  return (
    <>
      {!site.verified && (
        <Alert kind="warn">دامنه هنوز تأیید نشده و ترافیکی از سپر عبور نمی‌کند. از تب «اتصال دامنه» آن را تأیید کنید.</Alert>
      )}

      <div className="stat-grid">
        <div className="card stat">
          <span className="label">کل درخواست‌ها (۱۴ روز)</span>
          <span className="value">{fmtNum(total)}</span>
        </div>
        <div className="card stat">
          <span className="label">{site.settings.mode === "monitor" ? "حمله‌های ثبت‌شده" : "درخواست‌های مسدودشده"}</span>
          <span className="value" style={{ color: blocked ? "var(--danger-strong)" : undefined }}>{fmtNum(blocked)}</span>
        </div>
        <div className="card stat">
          <span className="label">نسبت مسدودشده</span>
          <span className="value">٪{rate.toLocaleString("fa-IR", { maximumFractionDigits: 1 })}</span>
        </div>
      </div>

      <section className="card card-pad stack">
        <div className="row" style={{ justifyContent: "space-between" }}>
          <h2>ترافیک روزانه</h2>
          <div className="legend" aria-hidden="true">
            <span><i style={{ background: "var(--accent-soft)", border: "1px solid var(--accent)" }} />همه‌ی درخواست‌ها</span>
            <span><i style={{ background: "var(--danger)" }} />مسدودشده</span>
          </div>
        </div>
        {total === 0 ? (
          <p className="muted">هنوز درخواستی ثبت نشده. بعد از اتصال دامنه، آمار اینجا نمایش داده می‌شود.</p>
        ) : (
          <div>
            <div className="chart" role="img" aria-label={`نمودار ترافیک ۱۴ روز اخیر: ${fmtNum(total)} درخواست، ${fmtNum(blocked)} مسدودشده`}>
              {data.days.map((d) => (
                <div key={d.day} className="col" title={`${fmtDay(d.day)}: ${fmtNum(d.requests)} درخواست، ${fmtNum(d.blocked)} مسدود`}>
                  <div className="bar" style={{ height: `${(d.requests / max) * 100}%`, display: "flex", flexDirection: "column", justifyContent: "flex-end", overflow: "hidden" }}>
                    <div className="bar-blocked" style={{ height: d.requests ? `${(d.blocked / d.requests) * 100}%` : 0 }} />
                  </div>
                </div>
              ))}
            </div>
            <div className="chart-axis" aria-hidden="true">
              {data.days.map((d, i) => <span key={d.day}>{i % 2 === 0 ? fmtDay(d.day) : ""}</span>)}
            </div>
          </div>
        )}
      </section>

      <div className="split-3">
        <TopList title="بیشترین قانون‌های فعال‌شده" items={data.top_rules} format={ruleLabel} />
        <TopList title="IPهای مهاجم" items={data.top_ips} ltr />
        <TopList title="مسیرهای هدف" items={data.top_paths} ltr />
      </div>
    </>
  );
}

function TopList({ title, items, format, ltr }: { title: string; items: Count[]; format?: (v: string) => string; ltr?: boolean }) {
  return (
    <section className="card card-pad stack" style={{ alignContent: "start" }}>
      <h3>{title}</h3>
      {items.length === 0 ? (
        <p className="subtle">موردی در ۱۴ روز اخیر نبود.</p>
      ) : (
        <ul className="top-list">
          {items.map((it) => (
            <li key={it.value}>
              <bdi className={`v${ltr ? " mono" : ""}`} dir={ltr ? "ltr" : undefined} title={it.value}>
                {format ? format(it.value) : it.value}
              </bdi>
              <span className="num muted">{fmtNum(it.count)}</span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
