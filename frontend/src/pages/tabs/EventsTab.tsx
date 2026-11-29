import { useState } from "react";
import { RefreshCw, ShieldCheck } from "lucide-react";
import { api, type SecurityEvent, type Site } from "../../api";
import { fmtDateTime, ruleLabel } from "../../format";
import { Alert, Empty, Skeleton, useAsync } from "../../components/ui";

export function EventsTab({ site }: { site: Site }) {
  const first = useAsync(() => api.events(site.id), [site.id]);
  const [more, setMore] = useState<SecurityEvent[]>([]);
  const [cursor, setCursor] = useState<number | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);
  const [moreError, setMoreError] = useState<string | null>(null);

  const events = [...(first.data?.events ?? []), ...more];
  const next = cursor ?? first.data?.next_before ?? 0;

  async function loadMore() {
    setLoadingMore(true);
    setMoreError(null);
    try {
      const page = await api.events(site.id, next);
      setMore((m) => [...m, ...page.events]);
      setCursor(page.next_before);
    } catch (e) {
      setMoreError((e as Error).message);
    } finally {
      setLoadingMore(false);
    }
  }

  function refresh() {
    setMore([]);
    setCursor(null);
    first.reload();
  }

  if (first.error) return <Alert kind="danger">{first.error}</Alert>;

  return (
    <section className="card">
      <div className="card-head">
        <div className="titles">
          <h2>رویدادهای امنیتی</h2>
          <p>درخواست‌هایی که یکی از قانون‌ها را فعال کرده‌اند. رویدادها ۳۰ روز نگه داشته می‌شوند.</p>
        </div>
        <button className="btn" onClick={refresh} disabled={first.loading}>
          <RefreshCw aria-hidden="true" />
          به‌روزرسانی
        </button>
      </div>

      {first.loading ? (
        <div className="card-pad stack">{[0, 1, 2, 3].map((i) => <Skeleton key={i} h={36} />)}</div>
      ) : events.length === 0 ? (
        <Empty icon={<ShieldCheck />} title="هنوز حمله‌ای ثبت نشده" text="هر درخواستی که سپر مسدود یا ثبت کند، با دلیل و زمانش اینجا نمایش داده می‌شود." />
      ) : (
        <>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">زمان</th>
                  <th scope="col">قانون</th>
                  <th scope="col">نتیجه</th>
                  <th scope="col">IP</th>
                  <th scope="col">درخواست</th>
                  <th scope="col">شناسه</th>
                </tr>
              </thead>
              <tbody>
                {events.map((e) => (
                  <tr key={e.id}>
                    <td style={{ whiteSpace: "nowrap" }}>{fmtDateTime(e.ts)}</td>
                    <td>
                      <div>{ruleLabel(e.rule)}</div>
                      {e.detail && <bdi className="subtle mono" dir="ltr">{e.detail}</bdi>}
                    </td>
                    <td>
                      {e.action === "blocked"
                        ? <span className="badge badge-danger">مسدود شد</span>
                        : <span className="badge badge-warn">فقط ثبت شد</span>}
                    </td>
                    <td><bdi className="mono" dir="ltr">{e.ip}</bdi></td>
                    <td>
                      <bdi className="mono path" dir="ltr" title={e.path}>{e.method} {e.path}</bdi>
                      {e.user_agent && <bdi className="subtle path" dir="ltr" title={e.user_agent}>{e.user_agent}</bdi>}
                    </td>
                    <td><bdi className="mono subtle" dir="ltr">{e.ray_id}</bdi></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {moreError && <div className="card-pad"><Alert kind="danger">{moreError}</Alert></div>}
          {next > 0 && (
            <div className="card-pad" style={{ display: "flex", justifyContent: "center", borderTop: "1px solid var(--line)" }}>
              <button className="btn" onClick={loadMore} disabled={loadingMore}>
                {loadingMore ? "در حال بارگذاری…" : "نمایش موارد قدیمی‌تر"}
              </button>
            </div>
          )}
        </>
      )}
    </section>
  );
}
