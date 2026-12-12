// Providers that run on / read from the HOST itself (local CLIs, local model
// servers, the host's AWS profile, desktop app cookies). In multi-user mode
// they belong to the host owner: only the PRIMARY tenant may use them, unless
// MULTIUSER_SHARE_HOST_PROVIDERS=true.
import { currentTenantKeySync, PRIMARY_TENANT } from "./context.js";

export const HOST_BOUND_PROVIDERS = new Set([
  "devin-cli",       // spawns the host's devin CLI with its login
  "local-device",    // host text-to-speech
  "ollama-local",    // host's local Ollama
  "sdwebui",         // host's local Stable Diffusion WebUI
  "comfyui",         // host's local ComfyUI
  "minimax-code",    // reads the host's ~/.minimax lease
  "minimax-code-global",
]);

export function hostResourcesAllowed() {
  if (process.env.MULTIUSER_SHARE_HOST_PROVIDERS === "true") return true;
  return currentTenantKeySync() === PRIMARY_TENANT;
}

export function isProviderAllowedForTenant(provider) {
  if (!provider || hostResourcesAllowed()) return true;
  return !HOST_BOUND_PROVIDERS.has(String(provider));
}

/** Credentials that would make a provider read host secrets (AWS profile from ~/.aws). */
export function isConnectionAllowedForTenant(credentials) {
  if (!credentials || hostResourcesAllowed()) return true;
  if (!isProviderAllowedForTenant(credentials.provider)) return false;
  const psd = credentials.providerSpecificData || {};
  if (psd.profile) return false; // Bedrock "profile" mode = host's AWS credentials
  return true;
}

/** Hook for getModelInfo(): hide host-bound providers from other tenants. */
export function filterModelInfo(info) {
  if (info && info.provider && !isProviderAllowedForTenant(info.provider)) {
    return { ...info, provider: null, blockedReason: "host-bound provider (admin only)" };
  }
  return info;
}
