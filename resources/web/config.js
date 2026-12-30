// Global state
let providers = [];
let authStatus = {};
let currentTab = 'credentials';
const API_BASE = window.location.origin;

// DOM Elements
const tabs = document.querySelectorAll('.tab');
const tabContents = document.querySelectorAll('.tab-content');
const credentialsContainer = document.getElementById('credentials-container');
const jsonEditor = document.getElementById('json-editor');
const importModal = document.getElementById('import-modal');
const importFile = document.getElementById('import-file');
const serviceUrlSpan = document.getElementById('service-url');

// Initialize
document.addEventListener('DOMContentLoaded', () => {
    serviceUrlSpan.textContent = window.location.origin;
    loadProviders();
    setupEventListeners();
});

// Tab switching
tabs.forEach(tab => {
    tab.addEventListener('click', () => {
        const tabId = tab.dataset.tab;
        switchTab(tabId);
    });
});

function switchTab(tabId) {
    // Update active tab
    tabs.forEach(t => t.classList.remove('active'));
    document.querySelector(`[data-tab="${tabId}"]`).classList.add('active');

    // Update active content
    tabContents.forEach(c => c.classList.remove('active'));
    document.getElementById(`tab-${tabId}`).classList.add('active');

    currentTab = tabId;

    // Load proxy data if switching to proxy tab
    if (tabId === 'proxy' && window.proxyManager) {
        // Filter to only enabled providers
        const enabledProviders = window.providerEnableManager
            ? window.providerEnableManager.getFilteredProviders('proxy')
            : providers;
        window.proxyManager.init(enabledProviders);
        window.proxyManager.loadProxyForms();
    }

    // Load EPG mappings if switching to that tab
    if (tabId === 'epg-mapping' && window.epgMappingManager) {
        window.epgMappingManager.loadProviders();
    }
}

// Helper function to format timestamp to local date/time
function formatDateTime(timestamp) {
    try {
        if (!timestamp) return null;
        const date = new Date(timestamp * 1000); // Convert Unix timestamp to milliseconds
        if (isNaN(date.getTime())) return null;
        const day = String(date.getDate()).padStart(2, '0');
        const month = String(date.getMonth() + 1).padStart(2, '0');
        const year = date.getFullYear();
        const hours = String(date.getHours()).padStart(2, '0');
        const minutes = String(date.getMinutes()).padStart(2, '0');
        return `${day}.${month}.${year} ${hours}:${minutes}`;
    } catch (error) {
        console.error('Error formatting date:', error);
        return null;
    }
}

// Helper function to format relative time
function formatRelativeTime(seconds) {
    try {
        if (seconds === null || seconds === undefined) return null;

        const absSeconds = Math.abs(seconds);
        const isPast = seconds < 0;

        if (absSeconds < 60) {
            return isPast ? 'just expired' : 'in less than a minute';
        }

        const minutes = Math.floor(absSeconds / 60);
        if (minutes < 60) {
            const text = minutes === 1 ? '1 minute' : `${minutes} minutes`;
            return isPast ? `${text} ago` : `in ${text}`;
        }

        const hours = Math.floor(minutes / 60);
        if (hours < 24) {
            const text = hours === 1 ? '1 hour' : `${hours} hours`;
            return isPast ? `${text} ago` : `in ${text}`;
        }

        const days = Math.floor(hours / 24);
        const text = days === 1 ? '1 day' : `${days} days`;
        return isPast ? `${text} ago` : `in ${text}`;
    } catch (error) {
        console.error('Error formatting relative time:', error);
        return null;
    }
}

// Helper function to get authentication type description
function getAuthTypeDescription(status) {
    try {
        if (!status || !status.auth_type) {
            return 'Unknown authentication';
        }

        const authType = status.auth_type;

        // Map auth types to readable descriptions
        const authTypeMap = {
            'user_credentials': 'User Credentials authentication',
            'client_credentials': 'Client Credentials authentication',
            'anonymous': 'Anonymous authentication',
            'network_based': 'Network-based authentication',
            'device_registration': 'Device Registration authentication',
            'embedded_client': 'Embedded Client authentication'
        };

        return authTypeMap[authType] || `${authType.replace(/_/g, ' ')} authentication`;
    } catch (error) {
        console.error('Error getting auth type description:', error);
        return 'Unknown authentication';
    }
}

// Helper function to format token expiration info
function formatTokenExpiration(status) {
    try {
        if (!status) return '';

        let expirationHTML = '';

        // Main token expiration
        if (status.token_expires_at) {
            const formattedDate = formatDateTime(status.token_expires_at);
            const relativeTime = formatRelativeTime(status.token_expires_in_seconds);

            if (formattedDate && relativeTime) {
                if (status.token_expires_in_seconds < 0) {
                    // Expired
                    expirationHTML += `
                        <div class="token-expiration expired">
                            <i class="fas fa-clock"></i> Token expired ${relativeTime}
                        </div>
                    `;
                } else {
                    // Valid
                    expirationHTML += `
                        <div class="token-expiration">
                            <i class="fas fa-clock"></i> Token expires: ${formattedDate} (${relativeTime})
                        </div>
                    `;
                }
            }
        }

        // Refresh token expiration (if available)
        if (status.refresh_token_expires_at) {
            const formattedDate = formatDateTime(status.refresh_token_expires_at);
            const relativeTime = formatRelativeTime(status.refresh_token_expires_in_seconds);

            if (formattedDate && relativeTime) {
                if (status.refresh_token_expires_in_seconds < 0) {
                    // Expired
                    expirationHTML += `
                        <div class="token-expiration expired">
                            <i class="fas fa-sync-alt"></i> Refresh token expired ${relativeTime}
                        </div>
                    `;
                } else {
                    // Valid
                    expirationHTML += `
                        <div class="token-expiration">
                            <i class="fas fa-sync-alt"></i> Refresh token expires: ${formattedDate} (${relativeTime})
                        </div>
                    `;
                }
            }
        }

        return expirationHTML;
    } catch (error) {
        console.error('Error formatting token expiration:', error);
        return '';
    }
}

// Load providers from API
async function loadProviders() {
    try {
        const response = await fetch(`${API_BASE}/api/providers`);
        if (!response.ok) throw new Error(`HTTP ${response.status}`);

        const data = await response.json();
        providers = data.providers; // Enabled providers with full details

        // NEW: Store all_providers metadata for enable/disable functionality
        window.allProvidersMetadata = data.all_providers || [];

        // Initialize enable manager with all_providers metadata
        if (window.providerEnableManager) {
            await window.providerEnableManager.init(data.all_providers || []);
        }

        // Load auth status for each provider
        await loadAuthStatus();

        renderCredentialsForms();

    } catch (error) {
        credentialsContainer.innerHTML = `
            <div class="alert alert-error">
                <i class="fas fa-exclamation-circle"></i>
                <div>
                    <strong>Failed to load providers</strong>
                    <p>${error.message}</p>
                    <p>Make sure the Ultimate Backend service is running.</p>
                </div>
            </div>
        `;
        console.error('Error loading providers:', error);
    }
}

// Load authentication status for all providers
async function loadAuthStatus() {
    for (const provider of providers) {
        try {
            const response = await fetch(`${API_BASE}/api/providers/${provider.name}/auth/status`);
            if (response.ok) {
                authStatus[provider.name] = await response.json();
            }
        } catch (error) {
            console.warn(`Failed to load auth status for ${provider.name}:`, error);
        }
    }
}

// Render credentials forms
async function renderCredentialsForms() {
    // Use all_providers metadata instead of just enabled providers
    const allProviders = window.allProvidersMetadata || [];

    if (allProviders.length === 0) {
        credentialsContainer.innerHTML = `
            <div class="empty-state">
                <i class="fas fa-tv"></i>
                <p>No providers configured</p>
                <p>Check your provider configuration files</p>
            </div>
        `;
        return;
    }

    // Add filter UI
    if (window.addFilterUI) {
        window.addFilterUI();
    }

    // Load credentials for all providers in parallel
    const credentialsPromises = allProviders.map(async (providerMetadata) => {
        const provider_name = providerMetadata.name;

        // Get full provider details from the enabled providers array if available
        const provider = providers.find(p => p.name === provider_name) || {
            name: provider_name,
            label: providerMetadata.label,
            logo: providerMetadata.logo,
            country: providerMetadata.country,
            auth: providerMetadata.auth || {}
        };

        try {
            // Only try to fetch credentials for enabled providers with full details
            let existingCreds = null;

            // Only fetch credentials if provider is enabled and instance_ready
            if (providerMetadata.enabled && providerMetadata.instance_ready) {
                try {
                    const credsResponse = await fetch(`${API_BASE}/api/providers/${provider_name}/credentials`);
                    if (credsResponse.ok) {
                        const credsData = await credsResponse.json();
                        if (credsData.has_credentials) {
                            existingCreds = credsData;
                        }
                    }
                } catch (credErr) {
                    console.debug(`Could not fetch credentials for ${provider_name}:`, credErr);
                }
            }

            // Get auth information from provider
            const auth = provider.auth || {};

            // Determine UI based on auth properties
            const needsUserCredentials = auth.needs_user_credentials || false;
            const needsClientCredentials = auth.needs_client_credentials || false;
            const isAnonymous = auth.is_anonymous || false;
            const isNetworkBased = auth.is_network_based || false;
            const usesEmbeddedClient = auth.uses_embedded_client || false;
            const usesDeviceRegistration = auth.uses_device_registration || false;

            const usesEmailCode = auth.preferred_auth_type === 'email_code';
            const usesTokenImport = auth.preferred_auth_type === 'token_import';

            // Get current auth status (only for enabled providers)
            const status = (providerMetadata.enabled && providerMetadata.instance_ready)
                ? (authStatus[provider_name] || {})
                : {};

            // Get enable/disable status from metadata
            const isEnabled = providerMetadata.enabled && providerMetadata.instance_ready;
            const canModify = window.providerEnableManager
                ? window.providerEnableManager.canModify(provider_name)
                : true;

            // Determine provider card class
            let providerCardClass = 'provider-card';
            if (!needsUserCredentials) {
                providerCardClass += ' client-credentials-only';
            }
            if (!isEnabled) {
                providerCardClass += ' disabled';
            }

            // Create toggle switch
            const toggleSwitch = window.createToggleSwitch
                ? window.createToggleSwitch(provider_name, isEnabled, canModify)
                : '';

            // Create form content based on auth type
            let formContent = '';

            if (usesTokenImport) {
                formContent = isEnabled ? `
                <div class="form-group">
                    <div id="link-${provider_name}"></div>
                    <label for="redirect-${provider_name}"><i class="fas fa-link"></i> Address after signing in (link method)</label>
                    <input type="text" id="redirect-${provider_name}" autocomplete="off" spellcheck="false"
                        placeholder="https://www.amazon.de/ap/maplanding?...">
                </div>
                <div class="form-group">
                    <label for="tokens-${provider_name}"><i class="fas fa-key"></i> Token JSON</label>
                    <textarea id="tokens-${provider_name}" rows="4" autocomplete="off" spellcheck="false"
                        placeholder='{"refresh_token": "...", "device_id": "..."}'></textarea>
                </div>
                ` : '';
            } else if (usesEmailCode) {
                formContent = isEnabled ? `
                <div class="form-group">
                    <label for="email-${provider_name}"><i class="fas fa-envelope"></i> Email</label>
                    <input type="email" id="email-${provider_name}" class="form-control"
                           placeholder="user@example.com">
                </div>
                <div class="form-group">
                    <label for="code-${provider_name}"><i class="fas fa-key"></i> Code from the email</label>
                    <input type="text" id="code-${provider_name}" class="form-control"
                           inputmode="numeric" autocomplete="one-time-code">
                </div>
                ` : `
                <div class="no-credentials-required">
                    <i class="fas fa-envelope"></i>
                    <strong>Login by emailed code</strong>
                    <p>Enable the provider to log in.</p>
                </div>
                `;
            } else if (needsUserCredentials) {
                // User credentials form
                formContent = `
                <div class="form-group">
                    <label for="username-${provider_name}">
                        <i class="fas fa-user"></i> Username/Email
                    </label>
                    <input type="text"
                           id="username-${provider_name}"
                           class="form-control"
                           placeholder="user@example.com"
                           value="${existingCreds?.username_masked || ''}"
                           ${existingCreds?.username_masked ? 'readonly style="background-color:#f5f5f5;"' : ''}>
                    ${existingCreds?.username_masked ? `
                    <small style="color:#666; display:block; margin-top:5px;">
                        <i class="fas fa-info-circle"></i> Credentials saved. Enter new values to update.
                    </small>
                    ` : ''}
                </div>

                <div class="form-group">
                    <label for="password-${provider_name}">
                        <i class="fas fa-lock"></i> ${existingCreds ? 'New Password (leave blank to keep current)' : 'Password'}
                    </label>
                    <input type="password"
                           id="password-${provider_name}"
                           class="form-control"
                           placeholder="${existingCreds ? '•••••••••' : '•••••••••'}"
                           value="">
                </div>
                `;
            } else if (needsClientCredentials && !needsUserCredentials) {
                // Client credentials only (no user input needed)
                formContent = `
                <div class="no-credentials-required">
                    <i class="fas fa-key"></i>
                    <strong>Client Credentials Only</strong>
                    <p>This provider uses hardcoded client credentials that don't require manual setup.</p>
                </div>
                `;
            } else if (isAnonymous || isNetworkBased || usesEmbeddedClient) {
                // No credentials required
                formContent = `
                <div class="no-credentials-required">
                    <i class="fas fa-check-circle"></i>
                    <strong>No Credentials Required</strong>
                    <p>This provider uses ${auth.preferred_auth_type?.replace('_', ' ') || 'automatic'} authentication.</p>
                </div>
                `;
            } else if (usesDeviceRegistration) {
                // Device registration
                formContent = `
                <div class="no-credentials-required">
                    <i class="fas fa-mobile-alt"></i>
                    <strong>Device Registration</strong>
                    <p>This provider requires device registration. Follow provider-specific setup instructions.</p>
                </div>
                `;
            } else {
                // Fallback for unknown auth types
                formContent = `
                <div class="no-credentials-required">
                    <i class="fas fa-question-circle"></i>
                    <strong>Authentication Type Unknown</strong>
                    <p>This provider's authentication method could not be determined.</p>
                </div>
                `;
            }

            // Create buttons based on auth type and enabled state
            let buttonsHTML = '';
            if (isEnabled && usesTokenImport) {
                buttonsHTML = `
                <div class="btn-group">
                    <button onclick="startLink('${provider_name}', 'code')" class="btn btn-primary">
                        <i class="fas fa-hashtag"></i> Sign in with code
                    </button>
                    <button onclick="startLink('${provider_name}', 'url')" class="btn btn-primary">
                        <i class="fas fa-external-link-alt"></i> Sign in with link
                    </button>
                    <button onclick="completeLink('${provider_name}')" class="btn btn-success">
                        <i class="fas fa-check"></i> Finish link sign-in
                    </button>
                    <button onclick="tokenImport('${provider_name}', 'import')" class="btn btn-primary">
                        <i class="fas fa-file-import"></i> Import tokens
                    </button>
                    <button onclick="tokenImport('${provider_name}', 'logout')" class="btn btn-danger">
                        <i class="fas fa-sign-out-alt"></i> Log out
                    </button>
                </div>
                `;
            } else if (isEnabled && usesEmailCode) {
                buttonsHTML = `
                <div class="btn-group">
                    <button onclick="codeLogin('${provider_name}', 'send')" class="btn btn-primary">
                        <i class="fas fa-paper-plane"></i> Send code
                    </button>
                    <button onclick="codeLogin('${provider_name}', 'verify')" class="btn btn-success">
                        <i class="fas fa-sign-in-alt"></i> Log in
                    </button>
                    <button onclick="codeLogin('${provider_name}', 'logout')" class="btn btn-danger">
                        <i class="fas fa-sign-out-alt"></i> Log out
                    </button>
                </div>
                `;
            } else if (isEnabled && needsUserCredentials) {
                buttonsHTML = `
                <div class="btn-group">
                    <button onclick="saveCredentials('${provider_name}')" class="btn btn-primary">
                        <i class="fas fa-save"></i> ${existingCreds ? 'Update' : 'Save'}
                    </button>
                    ${existingCreds ? `
                    <button onclick="deleteCredentials('${provider_name}')" class="btn btn-danger">
                        <i class="fas fa-trash"></i> Delete
                    </button>
                    ` : ''}
                    <button onclick="testAuth('${provider_name}')" class="btn btn-success">
                        <i class="fas fa-check"></i> Test
                    </button>
                </div>
                `;
            } else if (isEnabled) {
                // For non-user-credential providers, only show test button
                buttonsHTML = `
                <div class="btn-group">
                    <button onclick="testAuth('${provider_name}')" class="btn btn-success">
                        <i class="fas fa-check"></i> Test Connection
                    </button>
                </div>
                `;
            }

            return `
            <div class="${providerCardClass}" data-provider="${provider_name}">
                <div class="provider-header">
                    ${provider.logo ? `<img src="${provider.logo}" alt="${provider.label}" class="provider-logo">` : ''}
                    <div class="provider-info">
                        <h3>${provider.label}</h3>
                        <div class="provider-id">${provider_name} • ${provider.country}</div>
                        ${isEnabled ? `
                        <div class="auth-info">
                            <small><i class="fas fa-fingerprint"></i> ${getAuthTypeDescription(status)}</small>
                        </div>
                        <div id="status-${provider_name}" class="status-indicator">
                            ${getStatusIcon(status)}
                            ${getStatusText(status)}
                        </div>
                        ${formatTokenExpiration(status)}
                        ` : `
                        <div class="status-indicator status-warning">
                            <i class="fas fa-power-off"></i> Provider Disabled
                        </div>
                        `}
                    </div>
                    ${toggleSwitch}
                </div>

                ${formContent}
                ${buttonsHTML}
            </div>
            `;
        } catch (error) {
            console.error(`Error loading credentials for ${provider_name}:`, error);
            return ''; // Return empty string on error
        }
    });

    // Wait for all promises and render
    try {
        const htmls = await Promise.all(credentialsPromises);
        credentialsContainer.innerHTML = htmls.join('');

        // Apply current filter
        if (window.providerEnableManager) {
            window.providerEnableManager.applyFilter();
        }
    } catch (error) {
        console.error('Error rendering credentials forms:', error);
        credentialsContainer.innerHTML = `
            <div class="alert alert-error">
                <i class="fas fa-exclamation-circle"></i>
                <div>
                    <strong>Failed to render credentials</strong>
                    <p>${error.message}</p>
                </div>
            </div>
        `;
    }
}

// Helper functions
function getStatusIcon(status) {
    if (!status) return '<i class="fas fa-question-circle"></i>';

    switch (status.auth_state) {
        case 'authenticated':
        case 'AUTHENTICATED':
        case 'user_authenticated':
        case 'client_authenticated':
            return '<i class="fas fa-check-circle"></i>';
        case 'expired':
        case 'EXPIRED':
        case 'credentials_only':
            return '<i class="fas fa-exclamation-triangle"></i>';
        case 'not_authenticated':
        case 'NOT_AUTHENTICATED':
            return '<i class="fas fa-times-circle"></i>';
        case 'not_applicable':
        case 'NOT_APPLICABLE':
            return '<i class="fas fa-info-circle"></i>';
        default:
            return '<i class="fas fa-question-circle"></i>';
    }
}

function getStatusText(status) {
    if (!status) return 'Unknown';

    // Normalize auth_state to lowercase for comparison
    const authState = (status.auth_state || '').toLowerCase();

    switch (authState) {
        case 'authenticated':
            return 'Authenticated';
        case 'expired':
            return 'Token Expired (can refresh)';
        case 'not_authenticated':
            return 'Not Authenticated';
        case 'not_applicable':
            return 'No Auth Required';
        case 'user_authenticated':
            return 'User Authenticated';
        case 'client_authenticated':
            return 'Client Authenticated';
        case 'credentials_only':
            return 'Credentials Saved';
        default:
            return status.auth_state || 'Unknown';
    }
}

// API Functions
// Sign-in by device code or by pasted redirect URL
const linkTimers = {};

async function postJson(path, body) {
    const response = await fetch(`${API_BASE}${path}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || 'Request failed');
    return result;
}

async function startLink(providerName, method) {
    clearTimeout(linkTimers[providerName]);
    try {
        const link = await postJson(`/api/providers/${providerName}/auth/link`, { method });
        const box = document.getElementById(`link-${providerName}`);
        box.textContent = method === 'code' ? `Enter code ${link.code} at ` : 'Sign in, then paste the address below: ';
        const anchor = document.createElement('a');
        anchor.href = link.url;
        anchor.target = '_blank';
        anchor.rel = 'noopener noreferrer';
        anchor.textContent = method === 'code' ? link.url : 'open Amazon';
        box.appendChild(anchor);
        if (method === 'code') pollLink(providerName, link.interval, Date.now() + link.expires_in * 1000);
    } catch (error) {
        showAlert('error', error.message);
    }
}

function pollLink(providerName, interval, deadline) {
    linkTimers[providerName] = setTimeout(async () => {
        if (Date.now() > deadline) {
            showAlert('error', 'The code expired');
            return;
        }
        try {
            const result = await postJson(`/api/providers/${providerName}/auth/link/complete`, {});
            if (result.status !== 'logged_in') {
                pollLink(providerName, interval, deadline);
                return;
            }
            await linkDone();
        } catch (error) {
            showAlert('error', error.message);
        }
    }, (interval + 1) * 1000);
}

async function completeLink(providerName) {
    const redirect_url = document.getElementById(`redirect-${providerName}`)?.value.trim();
    if (!redirect_url) {
        showAlert('error', 'Paste the address of the page after signing in');
        return;
    }
    try {
        await postJson(`/api/providers/${providerName}/auth/link/complete`, { redirect_url });
        await linkDone();
    } catch (error) {
        showAlert('error', error.message);
    }
}

async function linkDone() {
    showAlert('success', 'Logged in');
    await loadAuthStatus();
    await renderCredentialsForms();
}

// Login by imported tokens: action is 'import' or 'logout'
async function tokenImport(providerName, action) {
    const options = { method: action === 'logout' ? 'DELETE' : 'POST' };
    if (action === 'import') {
        const raw = document.getElementById(`tokens-${providerName}`)?.value.trim();
        try {
            JSON.parse(raw);
        } catch (error) {
            showAlert('error', 'Paste the token file as valid JSON');
            return;
        }
        options.headers = { 'Content-Type': 'application/json' };
        options.body = raw;
    }

    try {
        const response = await fetch(`${API_BASE}/api/providers/${providerName}/auth/tokens`, options);
        const result = await response.json();
        if (!response.ok) {
            showAlert('error', result.error || 'Request failed');
            return;
        }
        showAlert('success', action === 'import' ? 'Logged in' : 'Logged out');
        await loadAuthStatus();
        await renderCredentialsForms();
    } catch (error) {
        showAlert('error', `Network error: ${error.message}`);
    }
}

// Login by emailed code: step is 'send', 'verify' or 'logout'
async function codeLogin(providerName, step) {
    const email = document.getElementById(`email-${providerName}`)?.value.trim();
    // Kept as a string: codes can start with 0
    const code = document.getElementById(`code-${providerName}`)?.value.trim();

    if (step !== 'logout' && !email) {
        showAlert('error', 'Enter your email address');
        return;
    }
    if (step === 'verify' && !code) {
        showAlert('error', 'Enter the code from the email');
        return;
    }

    const path = step === 'verify' ? 'auth/verify' : 'auth/code';
    const options = { method: step === 'logout' ? 'DELETE' : 'POST' };
    if (step !== 'logout') {
        options.headers = { 'Content-Type': 'application/json' };
        options.body = JSON.stringify(step === 'send' ? { email } : { email, code });
    }

    try {
        const response = await fetch(`${API_BASE}/api/providers/${providerName}/${path}`, options);
        const result = await response.json();
        if (!response.ok) {
            showAlert('error', result.error || 'Request failed');
            return;
        }
        if (step === 'send') {
            showAlert('success', 'Code sent. Check your email.');
            return;
        }
        showAlert('success', step === 'verify' ? 'Logged in' : 'Logged out');
        await loadAuthStatus();
        await renderCredentialsForms();
    } catch (error) {
        showAlert('error', `Network error: ${error.message}`);
    }
}

async function saveCredentials(providerName) {
    // Find the provider from the global providers array
    const provider = providers.find(p => p.name === providerName);
    if (!provider) {
        showAlert('error', `Provider ${providerName} not found`);
        return;
    }

    // Check auth properties
    const auth = provider.auth || {};

    // Check if provider actually needs user credentials
    if (!auth.needs_user_credentials) {
        const authType = auth.preferred_auth_type || 'unknown';
        const authTypeName = authType.replace('_', ' ');

        if (auth.needs_client_credentials && !auth.needs_user_credentials) {
            showAlert('info', `${provider.label} uses client credentials - credentials are hardcoded in the application`);
        } else if (auth.is_anonymous) {
            showAlert('info', `${provider.label} is an anonymous provider - no credentials needed`);
        } else if (auth.is_network_based) {
            showAlert('info', `${provider.label} uses network-based authentication - no manual setup needed`);
        } else if (auth.uses_embedded_client) {
            showAlert('info', `${provider.label} uses embedded client credentials - no manual setup needed`);
        } else if (auth.uses_device_registration) {
            showAlert('info', `${provider.label} requires device registration - follow provider setup instructions`);
        } else {
            showAlert('info', `${provider.label} uses ${authTypeName} authentication - no manual credential setup`);
        }
        return;
    }

    const usernameInput = document.getElementById(`username-${providerName}`);
    const passwordInput = document.getElementById(`password-${providerName}`);

    const username = usernameInput.value;
    const password = passwordInput.value;

    // For updates, username might be readonly with masked value
    // We need to check if user entered a new username
    const isMaskedUsername = usernameInput.hasAttribute('readonly');

    if (isMaskedUsername && !password) {
        // User is keeping existing credentials, no changes
        showAlert('info', 'No changes made to credentials');
        return;
    }

    if (!isMaskedUsername && (!username || !password)) {
        showAlert('error', 'Please enter both username and password for new credentials');
        return;
    }

    // Prepare credentials data
    const credentials = {};

    // Only include username if it's not masked/readonly (new or changed)
    if (!isMaskedUsername && username) {
        credentials.username = username;
    }

    // Only include password if provided (for updates, password can be empty)
    if (password) {
        credentials.password = password;
    }

    const statusEl = document.getElementById(`status-${providerName}`);
    if (statusEl) {
        statusEl.innerHTML = '<span class="loader"></span> Saving...';
    }

    try {
        const response = await fetch(`${API_BASE}/api/providers/${providerName}/credentials`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(credentials)
        });

        const result = await response.json();

        if (response.ok) {
            if (statusEl) {
                statusEl.className = 'status-indicator status-success';
                statusEl.innerHTML = '<i class="fas fa-check-circle"></i> Saved successfully';
            }

            // Clear password field for security
            passwordInput.value = '';

            // If username was changed, mark it as readonly with masked value
            if (!isMaskedUsername && username) {
                // Create a masked version for display
                let maskedUsername;
                if (username.includes('@')) {
                    const parts = username.split('@');
                    maskedUsername = parts[0].substring(0, 2) + '***@' + parts[1];
                } else {
                    maskedUsername = username.substring(0, 2) + '***';
                }

                usernameInput.value = maskedUsername;
                usernameInput.readOnly = true;
                usernameInput.style.backgroundColor = '#f5f5f5';

                // Add info text
                const infoText = document.createElement('small');
                infoText.innerHTML = '<i class="fas fa-info-circle"></i> Credentials saved. Enter new values to update.';
                infoText.style.cssText = 'color:#666; display:block; margin-top:5px;';

                // Remove existing info if any
                const existingInfo = usernameInput.nextElementSibling;
                if (existingInfo && existingInfo.tagName === 'SMALL') {
                    existingInfo.remove();
                }

                usernameInput.parentNode.insertBefore(infoText, passwordInput.parentNode);
            }

            // Reload auth status
            await loadAuthStatus();

            // Re-render to show updated status and expiration
            await renderCredentialsForms();

            // Show success message
            const action = isMaskedUsername && !username ? 'Updated' : 'Saved';
            showAlert('success', `${action} credentials for ${provider.label}`);
        } else {
            if (statusEl) {
                statusEl.className = 'status-indicator status-error';
                statusEl.innerHTML = `<i class="fas fa-exclamation-circle"></i> ${result.error || 'Failed to save'}`;
            }
            showAlert('error', result.error || `Failed to save credentials for ${provider.label}`);
        }
    } catch (error) {
        if (statusEl) {
            statusEl.className = 'status-indicator status-error';
            statusEl.innerHTML = '<i class="fas fa-exclamation-circle"></i> Network error';
        }
        showAlert('error', `Network error: ${error.message}`);
        console.error('Save error:', error);
    }
}

async function deleteCredentials(providerName) {
    // Find the provider from the global providers array
    const provider = providers.find(p => p.name === providerName);
    if (!provider) {
        showAlert('error', `Provider ${providerName} not found`);
        return;
    }

    // Check auth properties
    const auth = provider.auth || {};

    // Check if provider actually uses user credentials
    if (!auth.needs_user_credentials) {
        const authType = auth.preferred_auth_type || 'unknown';
        const authTypeName = authType.replace('_', ' ');

        if (auth.needs_client_credentials && !auth.needs_user_credentials) {
            showAlert('info', `${provider.label} uses hardcoded client credentials - nothing to delete`);
        } else if (auth.is_anonymous) {
            showAlert('info', `${provider.label} is an anonymous provider - no credentials to delete`);
        } else if (auth.is_network_based) {
            showAlert('info', `${provider.label} uses network-based authentication - no credentials stored`);
        } else if (auth.uses_embedded_client) {
            showAlert('info', `${provider.label} uses embedded client credentials - nothing to delete`);
        } else if (auth.uses_device_registration) {
            showAlert('info', `${provider.label} uses device registration - no stored credentials to delete`);
        } else {
            showAlert('info', `${provider.label} uses ${authTypeName} authentication - no credentials to delete`);
        }
        return;
    }

    if (!confirm(`Delete credentials for ${providerName}?`)) return;

    const statusEl = document.getElementById(`status-${providerName}`);
    if (statusEl) {
        statusEl.innerHTML = '<span class="loader"></span> Deleting...';
    }

    try {
        const response = await fetch(`${API_BASE}/api/providers/${providerName}/credentials`, {
            method: 'DELETE'
        });

        if (response.ok) {
            // Reload auth status
            await loadAuthStatus();
            renderCredentialsForms();

            showAlert('success', `Credentials deleted for ${providerName}`);
        } else {
            const result = await response.json();
            if (statusEl) {
                statusEl.className = 'status-indicator status-error';
                statusEl.innerHTML = `<i class="fas fa-exclamation-circle"></i> ${result.error || 'Delete failed'}`;
            }
            showAlert('error', result.error || `Failed to delete credentials for ${providerName}`);
        }
    } catch (error) {
        if (statusEl) {
            statusEl.className = 'status-indicator status-error';
            statusEl.innerHTML = '<i class="fas fa-exclamation-circle"></i> Network error';
        }
        showAlert('error', `Network error: ${error.message}`);
        console.error('Delete error:', error);
    }
}

async function testAuth(providerName) {
    const statusEl = document.getElementById(`status-${providerName}`);
    if (!statusEl) {
        console.error(`Status element not found for ${providerName}`);
        return;
    }

    statusEl.innerHTML = '<span class="loader"></span> Testing...';

    try {
        const response = await fetch(`${API_BASE}/api/providers/${providerName}/auth/status`);
        const result = await response.json();

        if (response.ok) {
            // Update auth status in memory
            authStatus[providerName] = result;

            // Re-render to show updated status and expiration
            await renderCredentialsForms();

            if (result.is_ready) {
                showAlert('success', `${providerName} is ready to use`);
            } else {
                showAlert('warning', `${providerName} status: ${result.auth_state}`);
            }
        } else {
            statusEl.className = 'status-indicator status-error';
            statusEl.innerHTML = '<i class="fas fa-exclamation-circle"></i> Test failed';
            showAlert('error', `Test failed for ${providerName}`);
        }
    } catch (error) {
        statusEl.className = 'status-indicator status-error';
        statusEl.innerHTML = '<i class="fas fa-exclamation-circle"></i> Network error';
        showAlert('error', `Network error: ${error.message}`);
        console.error('Test error:', error);
    }
}

// UI Helper Functions
function showAlert(type, message) {
    const alert = document.createElement('div');
    alert.className = `alert alert-${type}`;
    alert.innerHTML = `
        <i class="fas fa-${type === 'success' ? 'check-circle' : type === 'error' ? 'exclamation-circle' : 'info-circle'}"></i>
        <div>${message}</div>
    `;

    // Insert at beginning of card body
    const cardBody = document.querySelector('.card-body');
    cardBody.insertBefore(alert, cardBody.firstChild);

    // Remove after 5 seconds
    setTimeout(() => alert.remove(), 5000);
}

function setupEventListeners() {
    // Export button
    document.getElementById('btn-export').addEventListener('click', exportConfig);
    document.getElementById('btn-export-json').addEventListener('click', exportConfig);

    // Import button
    document.getElementById('btn-import').addEventListener('click', () => importModal.style.display = 'flex');
    document.getElementById('btn-import-json').addEventListener('click', () => importModal.style.display = 'flex');

    // Import modal
    document.getElementById('btn-cancel-import').addEventListener('click', () => importModal.style.display = 'none');
    document.getElementById('btn-confirm-import').addEventListener('click', importConfig);

    // Apply JSON config
    document.getElementById('btn-apply-json').addEventListener('click', applyJsonConfig);

    // Test connection
    document.getElementById('btn-test-connection').addEventListener('click', testApiConnection);

    // Clear all
    document.getElementById('btn-clear-all').addEventListener('click', clearAllConfigurations);
}

async function exportConfig() {
    try {
        const response = await fetch(`${API_BASE}/api/config/export`);
        if (!response.ok) throw new Error('Export failed');

        const data = await response.json();

        // Create download link
        const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `ultimate_backend_config_${new Date().toISOString().slice(0,10)}.json`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);

        showAlert('success', 'Configuration exported successfully');
    } catch (error) {
        showAlert('error', `Export failed: ${error.message}`);
    }
}

async function importConfig() {
    const file = importFile.files[0];
    if (!file) {
        showAlert('error', 'Please select a file first');
        return;
    }

    try {
        const text = await file.text();
        const config = JSON.parse(text);

        const response = await fetch(`${API_BASE}/api/config/import`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(config)
        });

        if (response.ok) {
            showAlert('success', 'Configuration imported successfully');
            importModal.style.display = 'none';
            importFile.value = '';

            // Reload providers
            await loadProviders();
        } else {
            const result = await response.json();
            showAlert('error', result.error || 'Import failed');
        }
    } catch (error) {
        showAlert('error', `Import failed: ${error.message}`);
    }
}

async function applyJsonConfig() {
    const jsonText = jsonEditor.value.trim();
    if (!jsonText) {
        showAlert('error', 'Please enter JSON configuration');
        return;
    }

    try {
        const config = JSON.parse(jsonText);

        const response = await fetch(`${API_BASE}/api/config/import`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(config)
        });

        if (response.ok) {
            showAlert('success', 'Configuration applied successfully');
            jsonEditor.value = '';

            // Reload providers
            await loadProviders();
        } else {
            const result = await response.json();
            showAlert('error', result.error || 'Failed to apply configuration');
        }
    } catch (error) {
        showAlert('error', `Invalid JSON: ${error.message}`);
    }
}

async function testApiConnection() {
    try {
        const response = await fetch(`${API_BASE}/api/providers`);
        if (response.ok) {
            showAlert('success', 'API connection successful');
        } else {
            showAlert('error', `API returned ${response.status}`);
        }
    } catch (error) {
        showAlert('error', `API connection failed: ${error.message}`);
    }
}

async function clearAllConfigurations() {
    if (!confirm('Are you sure you want to clear ALL configurations? This cannot be undone.')) {
        return;
    }

    if (!confirm('This will delete all credentials and proxy settings. Are you REALLY sure?')) {
        return;
    }

    try {
        // Get all providers first
        const response = await fetch(`${API_BASE}/api/providers`);
        const data = await response.json();

        // Delete credentials for all providers
        for (const provider of data.providers) {
            // Skip client-only providers
            if (provider.requires_user_credentials) {
                await fetch(`${API_BASE}/api/providers/${provider.name}/credentials`, {
                    method: 'DELETE'
                });
            }

            // Delete proxy configurations
            await fetch(`${API_BASE}/api/providers/${provider.name}/proxy`, {
                method: 'DELETE'
            });
        }

        showAlert('success', 'All configurations cleared');

        // Reload providers
        await loadProviders();

        // Reload proxy forms if proxy manager exists and we're on proxy tab
        if (window.proxyManager && currentTab === 'proxy') {
            window.proxyManager.init(data.providers);
            window.proxyManager.loadProxyForms();
        }
    } catch (error) {
        showAlert('error', `Failed to clear configurations: ${error.message}`);
    }
}

// Make functions available globally
window.saveCredentials = saveCredentials;
window.deleteCredentials = deleteCredentials;
window.testAuth = testAuth;
window.loadProviders = loadProviders; // Export for provider toggle reload