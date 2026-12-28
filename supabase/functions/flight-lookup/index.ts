// Looks up one flight (number + date) in AeroDataBox and returns its legs.
// The key lives in the AERODATABOX_KEY secret, so it never reaches the browser.
// Deployed with verify_jwt=false because this function checks the sign-in itself (step 1).
// The free plan is small and shared by everyone, so fd_claim_flight_lookup() enforces the limits
// before anything is spent. If that check can't run, nothing is looked up.
const cors = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
};
const DAY = 86400000;
const API_HOST = 'aerodatabox.p.rapidapi.com';

const reply = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...cors, 'Content-Type': 'application/json' } });

// AeroDataBox writes times as "2026-12-20 16:45Z"
const ms = (t: any) => (t?.utc ? Date.parse(String(t.utc).replace(' ', 'T')) : NaN);

function minutes(dep: any, arr: any): number | null {
  for (const k of ['revisedTime', 'scheduledTime']) {
    const m = Math.round((ms(arr?.[k]) - ms(dep?.[k])) / 60000);
    if (m >= 10 && m <= 24 * 60) return m;
  }
  return null;
}

export function toLegs(list: any): unknown[] {
  const seen = new Set<string>();
  const legs: unknown[] = [];
  for (const f of Array.isArray(list) ? list : []) {
    const dep = f?.departure?.airport?.iata, arr = f?.arrival?.airport?.iata;
    if (!/^[A-Z]{3}$/.test(dep ?? '') || !/^[A-Z]{3}$/.test(arr ?? '') || dep === arr) continue;
    if (/^cancell?ed/i.test(f.status ?? '') || seen.has(dep + arr)) continue;
    seen.add(dep + arr);
    legs.push({
      dep, arr,
      airline: f.airline?.name ?? null,
      reg: f.aircraft?.reg ?? null,
      model: f.aircraft?.model ?? null,
      min: minutes(f.departure, f.arrival),
    });
  }
  return legs;
}

export async function handler(req: Request): Promise<Response> {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: cors });
  if (req.method !== 'POST') return reply({ status: 'bad_request' }, 405);
  const base = Deno.env.get('SUPABASE_URL')!, service = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!;
  try {
    // 1. Signed-in users only
    const auth = req.headers.get('Authorization') ?? '';
    const who = await fetch(base + '/auth/v1/user', { headers: { Authorization: auth, apikey: service } });
    const uid = who.ok ? (await who.json())?.id : null;
    if (!uid) return reply({ status: 'signed_out' }, 401);

    // 2. A real flight number, on a date the service can know about
    const input = await req.json().catch(() => null);
    const fn = String(input?.fn ?? '').toUpperCase().replace(/[\s-]/g, '');
    const date = String(input?.date ?? '');
    if (!/^([A-Z]{3}|[A-Z][A-Z0-9]|[0-9][A-Z])\d{1,4}[A-Z]?$/.test(fn) || !/^\d{4}-\d{2}-\d{2}$/.test(date)) {
      return reply({ status: 'bad_request' }, 400);
    }
    const away = (Date.parse(date + 'T12:00:00Z') - Date.now()) / DAY;
    if (!(away > -365 && away < 330)) return reply({ status: 'none' });

    const key = Deno.env.get('AERODATABOX_KEY')?.trim();
    if (!key) return reply({ status: 'off' });

    // 3. Room left in the free plan?
    const claim = await fetch(base + '/rest/v1/rpc/fd_claim_flight_lookup', {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + service, apikey: service, 'Content-Type': 'application/json' },
      body: JSON.stringify({ uid }),
    });
    if (!claim.ok) {
      console.error('limit check failed', claim.status, await claim.text());
      return reply({ status: 'off' });
    }
    if ((await claim.json()) !== true) return reply({ status: 'limit' });

    // 4. Look it up
    const r = await fetch(
      `https://${API_HOST}/flights/number/${fn}/${date}?dateLocalRole=Departure&withAircraftImage=false&withLocation=false&withFlightPlan=false`,
      { headers: { 'X-RapidAPI-Key': key, 'X-RapidAPI-Host': API_HOST }, signal: AbortSignal.timeout(9000) },
    );
    if (r.status === 204 || r.status === 404) return reply({ status: 'none' });
    if (r.status === 429) return reply({ status: 'limit' });
    if (!r.ok) {
      console.error('AeroDataBox', r.status, (await r.text()).slice(0, 300));
      return reply({ status: r.status === 400 ? 'none' : 'off' });
    }
    const legs = toLegs(await r.json());
    return reply(legs.length ? { status: 'ok', legs } : { status: 'none' });
  } catch (e) {
    console.error('flight-lookup', e);
    return reply({ status: 'off' });
  }
}

if (import.meta.main) Deno.serve(handler);
