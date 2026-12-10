// npmCommand.js: build the command a user can copy to fix a package.
//
// SECURITY: people paste these into a terminal, and package names come from the scanned
// project, which could be written by anyone. A "name" like  x; rm -rf ~  must never end
// up in a command. So we only build one when the name and the version look completely
// normal. Anything else gets no command at all.

const SAFE_PACKAGE_NAME = /^(@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/i
const SAFE_VERSION = /^\d+\.\d+\.\d+(-[0-9a-z.-]+)?(\+[0-9a-z.-]+)?$/i

// A package you list yourself:  npm install lodash@4.17.21
// A package that came in through another one: installing it would NOT replace the nested copy,
// so we tell npm to override it everywhere, then reinstall.
export function buildFixCommand({ package_name: name, fixed_version: version, is_direct: isDirect }) {
  if (!version || !SAFE_PACKAGE_NAME.test(name) || !SAFE_VERSION.test(version)) return null
  if (isDirect) return `npm install ${name}@${version}`
  return `npm pkg set 'overrides[${name}]=${version}' && npm install`
}
