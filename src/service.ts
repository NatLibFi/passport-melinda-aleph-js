import HttpStatus from 'http-status';
import {URL} from 'url';
import {DOMParser, type Document} from '@xmldom/xmldom';
import {Error as AuthenticationError} from '@natlibfi/melinda-commons';
// import createDebugLogger from 'debug';

// const debugDev = createDebugLogger('@natlibfi/passport-melinda-aleph:dev');
// const debugDevData = debugDev.extend('data');

/**
 * Aleph config. Every field must be a non-empty string; {@link createService}
 * (and so `AlephStrategy`) checks this at runtime on construction.
 */
export interface AlephOptions {
  xServiceURL: string;
  userLibrary: string;
  ownAuthzURL: string;
  ownAuthzApiKey: string;
}

/**
 * Validate a raw Aleph config into an {@link AlephOptions}.
 *
 * Throws when any of `xServiceURL`, `userLibrary`, `ownAuthzURL` or
 * `ownAuthzApiKey` is missing or empty. Use it to validate config early, e.g.
 * at startup; {@link createService} validates its input the same way.
 */
export function createAlephOptions(input: Partial<AlephOptions>): AlephOptions {
  if (!isCompleteAlephOptions(input)) {
    throw new Error('Incomplete Aleph options: "xServiceURL", "userLibrary", "ownAuthzURL" and "ownAuthzApiKey" must be non-empty strings');
  }

  return input;
}

export function isCompleteAlephOptions(input: Partial<AlephOptions>): input is AlephOptions {
  return Boolean(input.xServiceURL && input.userLibrary && input.ownAuthzURL && input.ownAuthzApiKey);
}

export interface Name {
  givenName: string;
  familyName: string;
  middleName?: string;
}

/** Contact schema compliant profile: https://tools.ietf.org/html/draft-smarr-vcarddav-portable-contacts-00 */
export interface MelindaUser {
  id: string;
  displayName?: string;
  name?: Name;
  emails?: {value: string, type: 'work'}[];
  organization?: {name: string}[];
  authorization: string[];
}

/** Create the Aleph authentication service. Throws when a config field is empty or missing. */
export function createService(input: AlephOptions) {
  const {xServiceURL, userLibrary, ownAuthzURL, ownAuthzApiKey} = createAlephOptions(input);
  const xBaseURL = new URL(xServiceURL);

  xBaseURL.searchParams.set('op', 'user-auth');
  xBaseURL.searchParams.set('library', userLibrary);

  return {authenticate};

  async function authenticate({username, password}: {username: string, password: string}): Promise<MelindaUser> {
    const requestURL = new URL(xBaseURL);

    requestURL.searchParams.set('staff_user', username);
    requestURL.searchParams.set('staff_pass', password);

    // debugDev(`Fetching: ${requestURL}`);
    const response = await fetch(requestURL);
    const body = await response.text();
    // debugDevData(`Response (status: ${response.status}): ${JSON.stringify(body)}`);

    if (response.status !== HttpStatus.OK) {
      throw new AuthenticationError(response.status, body);
    }

    // @xmldom/xmldom v9.0.1
    // 0.9.1: DOMParser.parseFromString requires mimeType as second argument #713
    const doc = new DOMParser().parseFromString(body, 'text/xml');

    checkForErrors(doc);

    const userInfo = parseUserInfo(doc, username);
    const ownTags = await getOwnTags({ownAuthzURL, ownAuthzApiKey, username});

    return {...userInfo, authorization: ownTags};
  }
}

type Profile = Omit<MelindaUser, 'id' | 'authorization'>;

function checkForErrors(doc: Document): void {
  // No <reply> element, or first <reply> element is not "ok"
  const invalidReply = doc.getElementsByTagName('reply').item(0)?.textContent !== 'ok';
  const hasErrors = doc.getElementsByTagName('error').length > 0;

  if (invalidReply || hasErrors) {
    // debugDev(`We have some kind of error`)
    throw new AuthenticationError(HttpStatus.BAD_REQUEST, 'X-server authentication error');
  }
}

/* Returns contact schema compliant profile: https://tools.ietf.org/html/draft-smarr-vcarddav-portable-contacts-00 */
function parseUserInfo(doc: Document, username: string): Omit<MelindaUser, 'authorization'> {
  const z66 = doc.getElementsByTagName('z66').item(0);
  if (!z66) {
    // debugDev(`We have some kind of error`)
    throw new AuthenticationError(HttpStatus.BAD_REQUEST, 'X-server authentication error');
  }

  const profile = Array.from(z66.childNodes).reduce<Profile>(
    (data, node) => ({...data, ...parseZ66Field(node.nodeName, node.textContent ?? '')}),
    {}
  );

  return {...profile, id: username};
}

function parseZ66Field(nodeName: string, value: string): Profile {
  if (nodeName === 'z66-email') {
    return {emails: [{value, type: 'work'}]};
  }

  if (nodeName === 'z66-name') {
    return {displayName: value, name: parseName(value)};
  }

  if (nodeName === 'z66-department') {
    return {organization: [{name: value}]};
  }

  return {};
}

function parseName(value: string): Name {
  const parts = value.split(/ /u);
  // debugDev(`parseName: value: ${value}, parts: ${JSON.stringify(parts)}`)
  const obj: Name = {
    givenName: parts[0] ?? '', //first element
    familyName: parts.slice(-1)[0] ?? '' //last element
  };

  if (parts.length > 2) {
    const middle = parts.slice(1,-1).join(' '); // elements between first and last
    // debugDev(`parseName: middle: ${JSON.stringify(middle)}`);
    return {...obj, middleName: middle};
  }

  return obj;
}

async function getOwnTags({ownAuthzURL, ownAuthzApiKey, username}: {ownAuthzURL: string, ownAuthzApiKey: string, username: string}): Promise<string[]> {
  const url = new URL(`${ownAuthzURL}/${username}`);
  // debugDev(`Fetching OWN tags: ${url}`);
  const response = await fetch(url, {
    headers: {
      Authorization: `Bearer ${ownAuthzApiKey}`,
      Accept: 'application/json'
    }
  });
  // debugDevData(`OWN tags response status: ${response.status}`);
  if (response.status !== HttpStatus.OK) {
    throw new Error(`OWN auth API call failed (${response.status}): ${await response.text()}`);
  }

  // External data: validate once at the boundary, then trust the type
  const data: unknown = await response.json();
  if (!isStringArray(data)) {
    throw new Error(`OWN auth API returned an unexpected payload (status: ${response.status})`);
  }

  return data;
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === 'string');
}
