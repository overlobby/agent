// Cities our locations are in, or may be in next, by the code their names
// start with ("lon1"), their country's flag, and where they are. The signed list of locations
// has only the name, so a location in a city that is missing here keeps its
// name and gets a globe instead of a flag.
const CITIES: Record<string, [name: string, country: string, lat: number, lon: number]> = {
  ams: ['Amsterdam', 'nl', 52.37, 4.9],
  arn: ['Stockholm', 'se', 59.33, 18.07],
  sto: ['Stockholm', 'se', 59.33, 18.07],
  ath: ['Athens', 'gr', 37.98, 23.73],
  atl: ['Atlanta', 'us', 33.75, -84.39],
  bcn: ['Barcelona', 'es', 41.39, 2.17],
  ber: ['Berlin', 'de', 52.52, 13.4],
  bkk: ['Bangkok', 'th', 13.76, 100.5],
  blr: ['Bangalore', 'in', 12.97, 77.59],
  bog: ['Bogotá', 'co', 4.71, -74.07],
  bom: ['Mumbai', 'in', 19.08, 72.88],
  bos: ['Boston', 'us', 42.36, -71.06],
  bru: ['Brussels', 'be', 50.85, 4.35],
  bud: ['Budapest', 'hu', 47.5, 19.04],
  buh: ['Bucharest', 'ro', 44.43, 26.1],
  otp: ['Bucharest', 'ro', 44.43, 26.1],
  cdg: ['Paris', 'fr', 48.86, 2.35],
  par: ['Paris', 'fr', 48.86, 2.35],
  chi: ['Chicago', 'us', 41.88, -87.63],
  ord: ['Chicago', 'us', 41.88, -87.63],
  cph: ['Copenhagen', 'dk', 55.68, 12.57],
  dal: ['Dallas', 'us', 32.78, -96.8],
  dfw: ['Dallas', 'us', 32.78, -96.8],
  del: ['Delhi', 'in', 28.61, 77.21],
  den: ['Denver', 'us', 39.74, -104.99],
  dub: ['Dublin', 'ie', 53.35, -6.26],
  dus: ['Düsseldorf', 'de', 51.23, 6.78],
  dxb: ['Dubai', 'ae', 25.2, 55.27],
  eze: ['Buenos Aires', 'ar', -34.6, -58.38],
  bue: ['Buenos Aires', 'ar', -34.6, -58.38],
  fra: ['Frankfurt', 'de', 50.11, 8.68],
  gru: ['São Paulo', 'br', -23.55, -46.63],
  sao: ['São Paulo', 'br', -23.55, -46.63],
  hel: ['Helsinki', 'fi', 60.17, 24.94],
  hkg: ['Hong Kong', 'hk', 22.32, 114.17],
  hou: ['Houston', 'us', 29.76, -95.37],
  iad: ['Ashburn', 'us', 39.04, -77.49],
  icn: ['Seoul', 'kr', 37.57, 126.98],
  sel: ['Seoul', 'kr', 37.57, 126.98],
  ist: ['Istanbul', 'tr', 41.01, 28.98],
  jkt: ['Jakarta', 'id', -6.21, 106.85],
  cgk: ['Jakarta', 'id', -6.21, 106.85],
  jnb: ['Johannesburg', 'za', -26.2, 28.05],
  kix: ['Osaka', 'jp', 34.69, 135.5],
  osa: ['Osaka', 'jp', 34.69, 135.5],
  las: ['Las Vegas', 'us', 36.17, -115.14],
  lax: ['Los Angeles', 'us', 34.05, -118.24],
  lhr: ['London', 'gb', 51.51, -0.13],
  lon: ['London', 'gb', 51.51, -0.13],
  lim: ['Lima', 'pe', -12.05, -77.04],
  lis: ['Lisbon', 'pt', 38.72, -9.14],
  mad: ['Madrid', 'es', 40.42, -3.7],
  man: ['Manchester', 'gb', 53.48, -2.24],
  mel: ['Melbourne', 'au', -37.81, 144.96],
  mex: ['Mexico City', 'mx', 19.43, -99.13],
  mia: ['Miami', 'us', 25.76, -80.19],
  mil: ['Milan', 'it', 45.46, 9.19],
  mrs: ['Marseille', 'fr', 43.3, 5.37],
  nrt: ['Tokyo', 'jp', 35.68, 139.69],
  tyo: ['Tokyo', 'jp', 35.68, 139.69],
  nyc: ['New York', 'us', 40.71, -74.01],
  osl: ['Oslo', 'no', 59.91, 10.75],
  per: ['Perth', 'au', -31.95, 115.86],
  phx: ['Phoenix', 'us', 33.45, -112.07],
  prg: ['Prague', 'cz', 50.08, 14.44],
  scl: ['Santiago', 'cl', -33.45, -70.67],
  sea: ['Seattle', 'us', 47.61, -122.33],
  sfo: ['San Francisco', 'us', 37.77, -122.42],
  sgp: ['Singapore', 'sg', 1.35, 103.82],
  sin: ['Singapore', 'sg', 1.35, 103.82],
  sjc: ['San Jose', 'us', 37.34, -121.89],
  sof: ['Sofia', 'bg', 42.7, 23.32],
  syd: ['Sydney', 'au', -33.87, 151.21],
  tlv: ['Tel Aviv', 'il', 32.09, 34.78],
  tpe: ['Taipei', 'tw', 25.03, 121.57],
  vie: ['Vienna', 'at', 48.21, 16.37],
  waw: ['Warsaw', 'pl', 52.23, 21.01],
  yto: ['Toronto', 'ca', 43.65, -79.38],
  yyz: ['Toronto', 'ca', 43.65, -79.38],
  yul: ['Montreal', 'ca', 45.5, -73.57],
  yvr: ['Vancouver', 'ca', 49.28, -123.12],
  zrh: ['Zurich', 'ch', 47.38, 8.54],
}

// Only the flags above are bundled; a country new to the list goes in both.
// `circle-flags` is the package's folder (an alias in vite.config.ts and vitest.config.ts).
const FLAGS_BY_PATH = import.meta.glob<string>('circle-flags/flags/{ae,ar,at,au,be,bg,br,ca,ch,cl,co,cz,de,dk,es,fi,fr,gb,gr,hk,hu,id,ie,il,in,it,jp,kr,mx,nl,no,pe,pl,pt,ro,se,sg,th,tr,tw,us,za}.svg', {
  eager: true,
  query: '?url',
  import: 'default',
})
const FLAGS = new Map(Object.entries(FLAGS_BY_PATH).map(([path, url]) => [path.slice(path.lastIndexOf('/') + 1, -'.svg'.length), url]))

const BY_NAME = new Map(Object.values(CITIES).map((c) => [c[0].toLowerCase(), c]))

function find(name: string) {
  const m = /^(.*?)[ -]?(\d{0,3})$/.exec(name.trim().toLowerCase())
  const key = m?.[1] ?? ''
  const city = (Object.hasOwn(CITIES, key) ? CITIES[key] : undefined) ?? BY_NAME.get(key)
  return city ? { city, number: Number(m?.[2] || 1) } : null
}

/** "lon1" is London and "lon2" is London 2. A name we don't know stays as it is. */
export function placeName(name: string): string {
  const f = find(name)
  if (!f) return name
  return f.number > 1 ? `${f.city[0]} ${f.number}` : f.city[0]
}

/** The flag's image; null for a place we don't know. */
export function placeFlag(name: string): string | null {
  const f = find(name)
  return f ? (FLAGS.get(f.city[1]) ?? null) : null
}

/** Where it is on a map; null for a place we don't know. */
export function placeAt(name: string): { lat: number; lon: number } | null {
  const f = find(name)
  return f ? { lat: f.city[2], lon: f.city[3] } : null
}

/** Test-only (places.test.ts): every city code, to check each has a flag. */
export const CITY_CODES = Object.keys(CITIES)
