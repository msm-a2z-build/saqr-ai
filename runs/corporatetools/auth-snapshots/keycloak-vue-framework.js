const { createApp } = Vue;

// App configs loaded once with cache versioning and used globally
let APP_CONFIGS = null;

// Cache utilities loaded dynamically for cache versioning
let applyCacheVersion, importWithCacheVersion;

/**
 * Ensure cache utilities are loaded and available
 * @returns {Promise<void>}
 */
async function ensureCacheUtils() {
  if (!importWithCacheVersion) {
    const cacheUtils = await import('./utils/cache-utils.js');
    applyCacheVersion = cacheUtils.applyCacheVersion;
    importWithCacheVersion = cacheUtils.importWithCacheVersion;
  }
}

(async function initCacheUtils() {
  try {
    await ensureCacheUtils();
  } catch (error) {
    console.error('Failed to load cache-utils:', error);
  }
})();

/**
 * Load app config once and make it globally available
 * @returns {Promise<Object>} Object containing 
 * DEFAULT_APP_CONFIGS, COMPONENT_REGISTRY, THEME_PROPERTY_MAPPINGS
 */
async function ensureAppConfig() {
  if (!APP_CONFIGS) {
    await ensureCacheUtils();
    const currentUrl = new URL(import.meta.url);
    const configUrl = new URL('./config/app-config.js', currentUrl).pathname;
    const appConfigModule = await importWithCacheVersion(configUrl);

    // Set APP_CONFIGS as the loaded DEFAULT_APP_CONFIGS
    APP_CONFIGS = JSON.parse(JSON.stringify(appConfigModule.DEFAULT_APP_CONFIGS));

    // Make globally available for utils to access
    window.KEYCLOAK_APP_CONFIGS = appConfigModule.DEFAULT_APP_CONFIGS;
    window.KEYCLOAK_COMPONENT_REGISTRY = appConfigModule.COMPONENT_REGISTRY;
    window.KEYCLOAK_THEME_PROPERTY_MAPPINGS = appConfigModule.THEME_PROPERTY_MAPPINGS;

    return appConfigModule;
  }

  return {
    DEFAULT_APP_CONFIGS: window.KEYCLOAK_APP_CONFIGS,
    COMPONENT_REGISTRY: window.KEYCLOAK_COMPONENT_REGISTRY,
    THEME_PROPERTY_MAPPINGS: window.KEYCLOAK_THEME_PROPERTY_MAPPINGS
  };
}

/**
 * Build template URL from resources path
 * @param {string} resourcesPath - Base resources path
 * @param {string} templateName - Template filename
 * @returns {Promise<string>} Complete template URL
 */
async function buildTemplateUrl(resourcesPath, templateName, templateFolder = 'default') {

  // Fallback to relative path
  if (!resourcesPath) {
    const url = `../shared/vue-framework/templates/${templateFolder}/${templateName}`;
    return await applyCacheVersion(url);
  }

  let cleanPath = resourcesPath.replace(/\\/g, '');
  if (!cleanPath.startsWith('/')) {
    cleanPath = '/' + cleanPath;
  }

  const fullPath = `${cleanPath}/shared/vue-framework/templates/${templateFolder}/${templateName}`;
  const baseUrl = new URL(fullPath, window.location.origin);

  return await applyCacheVersion(baseUrl.href);
}

/**
 * Parse theme properties and build app configs
 */
async function buildAppConfigs(themeProperties = {}) {

  const { THEME_PROPERTY_MAPPINGS } = await ensureAppConfig();
  const configs = JSON.parse(JSON.stringify(APP_CONFIGS));

  // Apply loginTheme property overrides
  const loginTheme = themeProperties.loginTheme;
  if (loginTheme && THEME_PROPERTY_MAPPINGS.loginTheme && THEME_PROPERTY_MAPPINGS.loginTheme[loginTheme]) {
    const overrides = THEME_PROPERTY_MAPPINGS.loginTheme[loginTheme];
    Object.entries(overrides).forEach(([appType, config]) => {
      if (configs[appType]) {
        Object.assign(configs[appType], config);
      }
    });
  }

  return configs;
}

/**
 * Parse theme properties from data attributes or meta tags
 */
function parseThemeProperties(element) {
  const properties = {};

  // Method 1: Check data attributes on the element (if properties are passed via data attributes)
  if (element && element.dataset) {
    Object.keys(element.dataset).forEach(key => {
      if (key.startsWith('theme')) {

        // Convert from camelCase data attribute to property name
        // themeLoginTheme -> loginTheme
        const propertyName = key.replace(/^theme/, '').replace(/^[A-Z]/, match => match.toLowerCase());
        properties[propertyName] = element.dataset[key];
      }
    });
  }

  // Method 2: Check for theme properties in meta tags
  const metaTags = document.querySelectorAll('meta[name^="theme."]');
  metaTags.forEach(meta => {
    const propertyName = meta.getAttribute('name').replace('theme.', '');
    properties[propertyName] = meta.getAttribute('content');
  });

  return properties;
}


/**
 * Register components based on template usage
 * @param {Object} app - Vue app instance
 * @param {string} template - Template content to scan for component usage
 */
async function registerRequiredComponents(app, template) {
  const { COMPONENT_REGISTRY } = await ensureAppConfig();

  // Get pre-loaded factory loader from registry
  const registryUrl = applyCacheVersion('./utils/utils-registry.js');
  const { getFactoryLoader } = await import(registryUrl);
  const { registerComponentWithDependencies, loadComponentByConfig } = getFactoryLoader();

  // Load every component the template uses (and their dependencies) in parallel up front; registration below then
  // runs in dependency order against the loader's cache. Failures are reported by the registration loop.
  const needed = new Set();
  const addWithDependencies = (name) => {
    const config = COMPONENT_REGISTRY[name];
    if (!config || needed.has(name)) return;
    needed.add(name);
    (config.dependencies || []).forEach(addWithDependencies);
  };
  Object.keys(COMPONENT_REGISTRY)
    .filter((name) => template.includes(`<${name}`))
    .forEach(addWithDependencies);
  await Promise.allSettled([...needed].map((name) => loadComponentByConfig(COMPONENT_REGISTRY[name])));

  // Track which components have been registered to avoid duplicates
  const registeredComponents = new Set();

  // Check template for component usage and register as needed
  for (const [componentName, config] of Object.entries(COMPONENT_REGISTRY)) {
    if (template.includes(`<${componentName}`)) {
      try {
        await registerComponentWithDependencies(app, componentName, config, registeredComponents);
      } catch (error) {
        console.error(`Failed to load and create component ${componentName}:`, error);
      }
    }
  }
}

/**
 * Initialize Keycloak Vue App
 *
 * @param {string} appType - Type of app ('login', 'register', etc.)
 * @param {Object} options - Optional configuration overrides
 * @returns {Promise<Object>} Vue app instance
 */

export async function initKeycloakApp(appType, options = {}) {
  await ensureAppConfig();

  // Initialize utils registry after app config is loaded
  const registryUrl = applyCacheVersion('./utils/utils-registry.js');
  const { initializeUtilsRegistry } = await import(registryUrl);
  await initializeUtilsRegistry();

  const mountPoint = options.mountPoint || APP_CONFIGS[appType]?.mountPoint || '#vue-auth-app';
  const appElement = document.querySelector(mountPoint);

  if (!appElement) {
    throw new Error(`Mount point ${mountPoint} not found`);
  }

  // Parse theme properties and rebuild app configs if needed
  const themeProperties = parseThemeProperties(appElement);
  if (Object.keys(themeProperties).length > 0) {
    APP_CONFIGS = await buildAppConfigs(themeProperties);
  }

  // Check if Vue app already exists on this element
  if (appElement.__vue_app__ || appElement._component) {
    return appElement.__vue_app__ || appElement._component;
  }

  // Check if we're already in the process of initializing (prevent duplicate async calls)
  if (appElement.__vue_initializing__) {
    return null;
  }

  // Mark as initializing
  appElement.__vue_initializing__ = true;

  try {
    const config = { ...APP_CONFIGS[appType], ...options };

    if (!config.templateName) {
      throw new Error(`Unknown app type: ${appType}`);
    }

    const result = await doInitKeycloakApp(appType, config, mountPoint);

    // Clear the initializing flag on success
    appElement.__vue_initializing__ = false;

    return result;

  } catch (error) {

    // Clear the initializing flag on error so initialization can be retried
    appElement.__vue_initializing__ = false;
    throw error;
  }
}

async function doInitKeycloakApp(appType, config, mountPoint) {
  try {
    // Get pre-loaded utilities from registry
    const registryUrl = applyCacheVersion('./utils/utils-registry.js');
    const { getTemplateLoader, getFactoryLoader } = await import(registryUrl);
    const { loadTemplate } = getTemplateLoader();
    const { loadFactory } = getFactoryLoader();

    let resourcesPath = config.resourcesPath;
    if (!resourcesPath) {
      const appElement = document.querySelector(config.mountPoint || '#vue-auth-app');
      if (appElement && appElement.dataset.urlResourcesPath) {
        resourcesPath = appElement.dataset.urlResourcesPath;
      }
    }

    const templateUrl = config.templatePath || await buildTemplateUrl(
      resourcesPath,
      config.templateName,
      config.templateFolder
    );

    // The page template and its component factory don't depend on each other, so fetch them in parallel
    const [template, componentFactory] = await Promise.all([
      loadTemplate(templateUrl),
      loadFactory(config.component)
    ]);
    const componentDef = await componentFactory();

    const app = createApp({
      ...componentDef,
      template
    });

    // Register global components based on template usage
    await registerRequiredComponents(app, template);

    app.mount(config.mountPoint || '#vue-auth-app');

    // Store Vue app reference on DOM element for duplicate detection
    const element = document.querySelector(config.mountPoint || '#vue-auth-app');
    if (element) {
      element.__vue_app__ = app;
      element.__vue_initializing__ = false; // Clear the initializing flag
    }

    return app;

  } catch (error) {
    console.error(`Failed to initialize ${appType} app:`, error);
    throw error;
  }
}
