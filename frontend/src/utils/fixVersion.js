// fixVersion.js: which version do we tell the user to upgrade to, for one vulnerability?
//
// One package can have several vulnerabilities, each fixed in a different version.
// The fix card recommends ONE version that fixes them all (the highest one).
// An opened vulnerability must show that same version, or the same package would get
// two different commands on the same page.

// Example: handlebars 4.7.6 has one problem fixed in 4.7.9 and another fixed in 4.7.10.
//          The fix card says 4.7.10, so this returns "4.7.10" for BOTH problems.
// Returns null when this problem has no published fix: upgrading would not solve it.
export function recommendedVersionFor(vulnerability, fixes) {
  if (!vulnerability.fixed_version) return null

  const fix = fixes.find(
    (candidate) =>
      candidate.package_name === vulnerability.package_name && candidate.current_version === vulnerability.package_version,
  )
  return fix?.fixed_version ?? vulnerability.fixed_version
}
