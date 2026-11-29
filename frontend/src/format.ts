const num = new Intl.NumberFormat("fa-IR");
const dateTime = new Intl.DateTimeFormat("fa-IR-u-ca-persian", {
  year: "numeric",
  month: "long",
  day: "numeric",
  hour: "2-digit",
  minute: "2-digit",
});
const shortDay = new Intl.DateTimeFormat("fa-IR-u-ca-persian", { month: "short", day: "numeric", timeZone: "UTC" });

export const fmtNum = (n: number) => num.format(n);
export const fmtDateTime = (iso: string) => dateTime.format(new Date(iso));
/** day is "YYYY-MM-DD" in UTC. */
export const fmtDay = (day: string) => shortDay.format(new Date(`${day}T00:00:00Z`));

/** Converts Persian and Arabic digits to Latin, so typed numbers validate. */
export function toLatinDigits(s: string): string {
  return s
    .replace(/[۰-۹]/g, (d) => String(d.charCodeAt(0) - 0x06f0))
    .replace(/[٠-٩]/g, (d) => String(d.charCodeAt(0) - 0x0660));
}

export const ruleLabels: Record<string, string> = {
  ip_blocklist: "IP مسدود",
  protected_path: "مسیر محافظت‌شده",
  rate_limit: "محدودیت تعداد درخواست",
  bad_bot: "ربات مخرب",
  sensitive_file: "فایل حساس",
  body_too_large: "حجم زیاد درخواست",
  sqli: "تزریق SQL",
  xss: "XSS",
  path_traversal: "پیمایش مسیر",
  command_injection: "تزریق فرمان",
};

export const ruleLabel = (r: string) => ruleLabels[r] ?? r;
