// Hosts based on the public "Copilot allowlist reference":
// https://docs.github.com/en/copilot/reference/copilot-allowlist-reference
// Wildcard entries (e.g. *.githubcopilot.com) are checked using a representative host.
window.CCC_ENDPOINTS = [
  { group: "Authentication", host: "github.com", url: "https://github.com/login", purpose: "Sign in to GitHub", plans: ["all"] },
  { group: "Authentication", host: "api.github.com", url: "https://api.github.com/", purpose: "User management and Copilot token exchange", plans: ["all"] },
  { group: "Authentication", host: "github.githubassets.com", url: "https://github.githubassets.com/favicons/favicon.svg", purpose: "Static assets used during sign-in", plans: ["all"] },
  { group: "Authentication", host: "avatars.githubusercontent.com", url: "https://avatars.githubusercontent.com/u/9919?s=16", purpose: "Avatars used during sign-in", plans: ["all"] },
  { group: "Copilot service", host: "api.githubcopilot.com", url: "https://api.githubcopilot.com/_ping", purpose: "Copilot chat and completions (*.githubcopilot.com)", plans: ["all"] },
  { group: "Copilot service", host: "api.individual.githubcopilot.com", url: "https://api.individual.githubcopilot.com/_ping", purpose: "Copilot Free / Pro / Pro+ (*.individual.githubcopilot.com)", plans: ["individual"] },
  { group: "Copilot service", host: "api.business.githubcopilot.com", url: "https://api.business.githubcopilot.com/_ping", purpose: "Copilot Business (*.business.githubcopilot.com)", plans: ["business"] },
  { group: "Copilot service", host: "api.enterprise.githubcopilot.com", url: "https://api.enterprise.githubcopilot.com/_ping", purpose: "Copilot Enterprise (*.enterprise.githubcopilot.com)", plans: ["enterprise"] },
  { group: "Copilot service", host: "copilot-proxy.githubusercontent.com", url: "https://copilot-proxy.githubusercontent.com/_ping", purpose: "Copilot suggestions API", plans: ["all"] },
  { group: "Copilot service", host: "origin-tracker.githubusercontent.com", url: "https://origin-tracker.githubusercontent.com/_ping", purpose: "Public code matching", plans: ["all"] },
  { group: "Telemetry & experiments", host: "collector.github.com", url: "https://collector.github.com/", purpose: "Analytics telemetry", plans: ["all"] },
  { group: "Telemetry & experiments", host: "copilot-telemetry.githubusercontent.com", url: "https://copilot-telemetry.githubusercontent.com/_ping", purpose: "Copilot client telemetry", plans: ["all"] },
  { group: "Telemetry & experiments", host: "default.exp-tas.com", url: "https://default.exp-tas.com/", purpose: "Copilot client experimentation", plans: ["all"] }
];
