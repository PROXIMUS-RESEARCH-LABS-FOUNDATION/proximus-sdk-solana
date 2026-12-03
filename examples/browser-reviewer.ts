// The authenticated backend must return client.authorize(action), including its execution claim.
import type { Reviewer } from "@proximuslabs/sdk-solana";

/** YOUR backend must authenticate the user and derive/validate authoritative payment data. */
export const reviewer: Reviewer = async (action, options) => {
  const response = await fetch("/api/security/authorize", {
    method: "POST", credentials: "same-origin", redirect: "error",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(action), signal: options?.signal,
  });
  if (!response.ok) throw new Error("Review unavailable");
  return response.json();
};
// Use an absolute HTTPS URL and your app's session token in React Native.
// Do not import/create a secret-key Proximus client in browser or app bundles.
