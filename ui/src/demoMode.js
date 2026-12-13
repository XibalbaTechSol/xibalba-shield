// Demo/simulated console data is opt-in only. Production builds default to
// honest empty/unavailable states; set VITE_SHIELD_DEMO_MODE=1 (or true/yes/on)
// at build time to seed the labeled demo fixtures. Demo data must always be
// rendered with a visible DEMO label (see DemoBanner) and never as telemetry.
const raw = String(import.meta.env?.VITE_SHIELD_DEMO_MODE || '').trim().toLowerCase()

export const DEMO_MODE = ['1', 'true', 'yes', 'on'].includes(raw)

/** Seed value only in demo mode; otherwise the honest empty value. */
export function demoSeed(demoValue, emptyValue) {
  return DEMO_MODE ? demoValue : emptyValue
}
