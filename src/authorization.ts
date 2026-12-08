export type SchemeCredentials =
  | {kind: 'credentials'; credentials: string}
  | {kind: 'challenge'}
  | {kind: 'malformed'};

/**
 * Extract the credentials of an `Authorization: <scheme> <credentials>` header.
 *
 * - `challenge`: no header, or another scheme
 * - `malformed`: the expected scheme, but not exactly one credentials part
 *
 * The scheme is matched case-insensitively (RFC 9110, section 11.1).
 */
export function parseAuthorizationScheme(header: string | undefined, scheme: string): SchemeCredentials {
  if (!header) {
    return {kind: 'challenge'};
  }

  const [headerScheme, credentials, ...rest] = header.trim().split(/\s+/u);

  if (headerScheme?.toLowerCase() !== scheme.toLowerCase()) {
    return {kind: 'challenge'};
  }

  if (!credentials || rest.length > 0) {
    return {kind: 'malformed'};
  }

  return {kind: 'credentials', credentials};
}
