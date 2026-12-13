// Demo/simulated device data is opt-in only (VITE_SHIELD_DEMO_MODE=1 at build
// time). Production defaults to honest empty/unavailable states, and demo
// fixtures must be labeled DEMO wherever rendered.
const raw = String(import.meta.env?.VITE_SHIELD_DEMO_MODE || '').trim().toLowerCase()

export const DEMO_MODE = ['1', 'true', 'yes', 'on'].includes(raw)

export function demoSeed(demoValue, emptyValue) {
  return DEMO_MODE ? demoValue : emptyValue
}
