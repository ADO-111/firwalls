import { Link, useParams, useSearchParams } from "react-router-dom";
import { BarChart3, ChevronLeft, Globe2, ListChecks, ScrollText, Settings2 } from "lucide-react";
import { api } from "../api";
import { Alert, Skeleton, useAsync } from "../components/ui";
import { SiteStatus } from "./SitesPage";
import { OverviewTab } from "./tabs/OverviewTab";
import { RulesTab } from "./tabs/RulesTab";
import { DnsTab } from "./tabs/DnsTab";
import { EventsTab } from "./tabs/EventsTab";
import { GeneralTab } from "./tabs/GeneralTab";

const tabs = [
  { id: "overview", label: "نمای کلی", icon: BarChart3 },
  { id: "rules", label: "قوانین امنیتی", icon: ListChecks },
  { id: "events", label: "رویدادها", icon: ScrollText },
  { id: "dns", label: "اتصال دامنه", icon: Globe2 },
  { id: "general", label: "تنظیمات سایت", icon: Settings2 },
] as const;
type TabId = (typeof tabs)[number]["id"];

export function SitePage() {
  const id = Number(useParams().id);
  const [params, setParams] = useSearchParams();
  const { data: site, setData: setSite, error, loading } = useAsync(() => api.site(id), [id]);

  const requested = params.get("tab") as TabId | null;
  const tab: TabId = tabs.some((t) => t.id === requested) ? requested! : site && !site.verified ? "dns" : "overview";

  if (loading && !site) {
    return (
      <div className="stack">
        <Skeleton h={28} w={260} />
        <Skeleton h={44} />
        <Skeleton h={320} />
      </div>
    );
  }
  if (error || !site) return <Alert kind="danger">{error ?? "سایت پیدا نشد."}</Alert>;

  return (
    <>
      <div className="page-head">
        <div className="titles">
          <nav className="breadcrumb" aria-label="مسیر">
            <Link to="/">سایت‌های من</Link>
            <ChevronLeft aria-hidden="true" />
          </nav>
          <div className="row">
            <h1><bdi dir="ltr">{site.domain}</bdi></h1>
            <SiteStatus site={site} />
          </div>
        </div>
      </div>

      <div className="tabs" role="tablist" aria-label="بخش‌های سایت">
        {tabs.map((t) => (
          <button
            key={t.id}
            role="tab"
            id={`tab-${t.id}`}
            aria-selected={tab === t.id}
            aria-controls="tabpanel"
            onClick={() => setParams({ tab: t.id }, { replace: true })}
          >
            <t.icon aria-hidden="true" />
            {t.label}
          </button>
        ))}
      </div>

      <div id="tabpanel" role="tabpanel" aria-labelledby={`tab-${tab}`} className="stack">
        {tab === "overview" && <OverviewTab site={site} />}
        {tab === "rules" && <RulesTab site={site} onSaved={setSite} />}
        {tab === "events" && <EventsTab site={site} />}
        {tab === "dns" && <DnsTab site={site} onVerified={setSite} />}
        {tab === "general" && <GeneralTab site={site} onSaved={setSite} />}
      </div>
    </>
  );
}
