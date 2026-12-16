// Welcome page entry login: id.<site>/auth/ -> realm login form -> CT Frontend.
//
// Runs one authorization-code + PKCE (S256) transaction for the keycloak-welcomelogin
// client, then navigates to CT Frontend, which starts its own login and reuses the
// realm SSO session. Nothing from this transaction (code, token, state) is passed on,
// stored or logged; the tokens are dropped with the page.

// Pass this module's ?v= cache-buster on to its imports (static imports can't carry it)
const VERSION = new URL(import.meta.url).search
const [{ allowLoginStart, isCallback, resetLoginStarts, resolveEntry }, { REALMS }] = await Promise.all([
  import(`./resolve-entry.js${VERSION}`),
  import(`./realms.js${VERSION}`),
])

const MESSAGES = {
  redirecting: 'Redirecting to sign inâ¦',
  continuing: 'Signed in. Continuingâ¦',
  unsupported: 'This address doesnât support signing in. Go to your providerâs website and choose Log in.',
  failed: 'We couldnât finish signing you in.',
  loop: 'Sign-in didnât complete.',
  storage: 'Your browser is blocking storage this page needs to sign you in. Allow site data, or sign in from your providerâs website.',
}

const root = document.getElementById('kwl')
const statusEl = document.getElementById('kwl-status')
const retryEl = document.getElementById('kwl-retry')

function show(message, canRetry) {
  statusEl.textContent = message
  retryEl.hidden = !canRetry
}

// Drop any callback parameters from the address bar before doing anything else visible
function cleanUrl() {
  if (window.location.hash || window.location.search) {
    window.history.replaceState(null, '', window.location.pathname)
  }
}

function startLogin(kc, entry) {
  let allowed
  try {
    allowed = allowLoginStart(window.sessionStorage, Date.now())
  } catch {
    show(MESSAGES.storage, false)
    return
  }
  if (!allowed) {
    show(MESSAGES.loop, true)
    return
  }

  show(MESSAGES.redirecting, false)
  Promise.resolve()
    .then(() => kc.login({ redirectUri: entry.redirectUri }))
    .catch(() => show(MESSAGES.failed, true))
}

async function main() {
  const config = {
    clientId: root.dataset.clientId,
    environment: root.dataset.environment,
    stagingBaseDomain: root.dataset.stagingBaseDomain,
    postLoginPath: root.dataset.postLoginPath,
  }

  const entry = resolveEntry(window.location, config, REALMS)
  if (!entry.ok || !config.clientId) {
    show(MESSAGES.unsupported, false)
    return
  }

  // "Try again" always starts a fresh transaction from a clean URL
  retryEl.addEventListener('click', () => {
    try {
      resetLoginStarts(window.sessionStorage)
    } catch {
      // storage problems are reported again on the next load
    }
    window.location.replace(entry.redirectUri)
  })

  if (typeof window.Keycloak !== 'function') {
    show(MESSAGES.failed, true)
    return
  }

  const kc = new window.Keycloak({ url: entry.keycloakUrl, realm: entry.realm, clientId: config.clientId })
  const callback = isCallback(window.location.hash)

  let authenticated
  try {
    authenticated = await kc.init({
      pkceMethod: 'S256',
      useNonce: true,
      responseMode: 'fragment',
      checkLoginIframe: false,
      redirectUri: entry.redirectUri,
      enableLogging: false,
    })
  } catch {
    // Invalid, expired or replayed callback, error= from Keycloak, or token endpoint failure
    cleanUrl()
    show(MESSAGES.failed, true)
    return
  }
  cleanUrl()

  if (authenticated) {
    show(MESSAGES.continuing, false)
    window.location.replace(entry.destination)
    return
  }

  // A callback the adapter didn't accept (unknown state, cleared storage): don't restart on our own
  if (callback) {
    show(MESSAGES.failed, true)
    return
  }

  startLogin(kc, entry)
}

main().catch(() => show(MESSAGES.failed, true))
