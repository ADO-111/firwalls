# Design profile: Separ (سپر) panel

- **Stack:** React 18 + Vite + TypeScript, plain CSS with tokens in `frontend/src/styles.css`, icons: lucide-react.
- **Language/direction:** Persian only, `<html lang="fa" dir="rtl">` (static). LTR islands: domains, IPs, URLs, paths, DNS records, ray IDs (`dir="ltr"` / `<bdi>`).
- **Font:** Vazirmatn (npm `vazirmatn`, self-hosted by Vite).
- **Audience:** site owners / sysadmins, Iranian; B2B, medium data density.
- **Dates/numbers:** Jalali via `Intl` `fa-IR-u-ca-persian`; Persian digits in UI, inputs normalized with `toLatinDigits`.
- **Theme:** light + dark via `prefers-color-scheme`. Accent deep green `#0b6b57` (dark: `#3fb594`). Danger red for blocked traffic only.

## Decisions log
- 2026-11-29: Product name «سپر» (Separ); green accent chosen for "protection/trust", not the generic blue/purple.
- 2026-11-29: Switch thumb animates `inset-inline-start`; tabs/segmented use per-item active styles (no sliding indicators) so RTL never misplaces them.
