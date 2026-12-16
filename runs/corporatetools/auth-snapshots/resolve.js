// Host -> realm / CT Frontend resolution and the login loop guard for the welcome login page.
// No DOM or network access here, so it can be unit tested with `node --test`.

// Leading label(s) that mark an identity host, removed exactly once to get the realm
const IDENTITY_PREFIX = {
  production: 'id.',
  staging: 'id.staging.',
}

// Lowercase ASCII DNS name; rejects trailing dots, empty labels, ports and IPv6 literals
const HOSTNAME = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/

const LOGIN_STARTS_KEY = 'kwl-login-starts'

/**
 * Work out the realm and the onward CT Frontend URL for this page's host.
 *
 * @param {{protocol: string, hostname: string, port: string}} location  window.location
 * @param {{environment: string, stagingBaseDomain: string, postLoginPath: string}} config  theme properties
 * @param {Map<string, string>} realms  approved realms, lowercase name -> realm name
 * @returns {{ok: true, realm: string, keycloakUrl: string, redirectUri: string, destination: string} | {ok: false, reason: string}}
 */
export function resolveEntry(location, config, realms) {
  const fail = (reason) => ({ ok: false, reason })

  const prefix = IDENTITY_PREFIX[config.environment]
  if (!prefix) return fail('environment')

  if (location.protocol !== 'https:' || location.port !== '') return fail('origin')

  const host = String(location.hostname)
  if (!HOSTNAME.test(host) || /\.\d+$/.test(host)) return fail('host') // IPv4 has a numeric last label
  if (!host.startsWith(prefix)) return fail('prefix')

  const realmKey = host.slice(prefix.length)
  const realm = realms.get(realmKey)
  if (!realm) return fail('realm')

  const path = config.postLoginPath
  if (typeof path !== 'string' || !path.startsWith('/') || path.startsWith('//')) return fail('config')

  let origin
  if (config.environment === 'production') {
    origin = `https://accounts.${realmKey}`
  } else {
    // Staging CT Frontend is <realm minus its last label>.<stagingBaseDomain>; multi-label realms have no staging host
    const site = realmKey.slice(0, realmKey.lastIndexOf('.'))
    if (!site || site.includes('.') || !config.stagingBaseDomain) return fail('staging')
    origin = `https://${site}.${config.stagingBaseDomain}`
  }

  return {
    ok: true,
    realm,
    keycloakUrl: `https://${host}/auth`,
    redirectUri: `https://${host}/auth/`,
    destination: origin + path,
  }
}

/** True when the URL fragment carries an OAuth authorization response. */
export function isCallback(hash) {
  return /(?:^#|&)(?:state|error|code)=/.test(String(hash))
}

/**
 * Record an automatic login start and say whether it may go ahead: at most `max`
 * per tab within `windowMs`, so a broken callback can't bounce the browser forever.
 * Throws if storage is unavailable.
 */
export function allowLoginStart(storage, now, { max = 2, windowMs = 120000 } = {}) {
  let starts
  try {
    starts = JSON.parse(storage.getItem(LOGIN_STARTS_KEY) || '[]')
  } catch {
    starts = []
  }
  starts = (Array.isArray(starts) ? starts : []).filter((t) => typeof t === 'number' && now - t >= 0 && now - t < windowMs)
  if (starts.length >= max) return false

  starts.push(now)
  storage.setItem(LOGIN_STARTS_KEY, JSON.stringify(starts))
  return true
}

/** Forget earlier automatic starts (an explicit "Try again"). */
export function resetLoginStarts(storage) {
  storage.removeItem(LOGIN_STARTS_KEY)
}
