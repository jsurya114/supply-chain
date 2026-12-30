// compareScans.js: what changed between the previous scan of a project and this one.
// Pure functions, no React, so `npm test` can check them.
//
// A "problem" is a known vulnerability (package version + id), a malware finding (package), or a warning sign
// (package + signal). Each problem is NEW, FIXED, UNCHANGED, or COULD NOT BE COMPARED.
//
// Rules that keep it honest ("never look clean"):
//   - a problem is FIXED only if the package was fully checked this time (or is gone). A check that failed is never "fixed".
//   - if either scan did not run the warning-sign checks, only vulnerabilities are compared, and that is said.
//   - an upgrade (the same package name, one version replaced by another) is summarised as one plain line
//     ("lodash 4.17.15 to 4.17.21: 3 problems fixed") instead of a pile of Fixed and New.
import { signalsWereChecked } from './alerts.js'

const packageLabel = (pkg) => `${pkg.name}@${pkg.version}`

function wasFullyChecked(pkg, kind) {
  if (!pkg) return false
  if (kind === 'malware') return pkg.malware_checked === true
  return pkg.incomplete !== true && pkg.registry_status === 'complete'
}

// Every problem in a scan, keyed so the same problem in two scans has the same key.
export function listProblems(scan, includeWarningSigns) {
  const problems = new Map()
  const names = new Map((scan.packages ?? []).map((pkg) => [pkg.key, pkg]))
  for (const vulnerability of scan.vulnerabilities ?? []) {
    const key = `v|${vulnerability.package_key}|${vulnerability.id}`
    problems.set(key, {
      key, kind: 'vulnerability', packageKey: vulnerability.package_key, name: vulnerability.package_name, version: vulnerability.package_version,
      text: `${vulnerability.cve_ids?.[0] ?? vulnerability.id} in ${vulnerability.package_name}@${vulnerability.package_version}`,
    })
  }
  if (includeWarningSigns) {
    for (const pkg of scan.packages ?? []) {
      if (pkg.malicious) {
        const key = `m|${pkg.key}`
        problems.set(key, { key, kind: 'malware', packageKey: pkg.key, name: pkg.name, version: pkg.version, text: `Malware report on ${packageLabel(pkg)} (${pkg.malicious.ids.join(', ')})` })
      }
      for (const flag of pkg.flags ?? []) {
        const key = `f|${pkg.key}|${flag.signal_id}`
        problems.set(key, { key, kind: 'warning sign', packageKey: pkg.key, name: pkg.name, version: pkg.version, text: `${packageLabel(pkg)}: ${flag.reason}` })
      }
    }
  }
  return { problems, packages: names }
}

const plural = (count, one, many) => `${count} ${count === 1 ? one : many}`

export function describeScoreChange(from, to) {
  if (from === to) return `The score is unchanged at ${to}.`
  const delta = Math.abs(to - from)
  return `The score went ${to > from ? 'up' : 'down'} from ${from} to ${to} (${to > from ? 'up' : 'down'} ${delta}).`
}

// Upgrades: for one package name, exactly one version left and exactly one version arrived.
function findUpgrades(previousPackages, currentPackages) {
  const versions = (packages) => {
    const byName = new Map()
    for (const pkg of packages.values()) {
      if (!byName.has(pkg.name)) byName.set(pkg.name, new Set())
      byName.get(pkg.name).add(pkg.version)
    }
    return byName
  }
  const before = versions(previousPackages)
  const after = versions(currentPackages)
  const upgrades = []
  for (const [name, oldVersions] of before) {
    const newVersions = after.get(name)
    if (!newVersions) continue
    const left = [...oldVersions].filter((version) => !newVersions.has(version))
    const arrived = [...newVersions].filter((version) => !oldVersions.has(version))
    if (left.length === 1 && arrived.length === 1) upgrades.push({ name, from: left[0], to: arrived[0], fromKey: `${name}@${left[0]}`, toKey: `${name}@${arrived[0]}` })
  }
  return upgrades
}

export function compareScans(previous, current) {
  const flagsCompared = signalsWereChecked(previous.summary) && signalsWereChecked(current.summary)
  const before = listProblems(previous, flagsCompared)
  const after = listProblems(current, flagsCompared)
  const upgrades = findUpgrades(before.packages, after.packages).map((upgrade) => {
    const newVersion = after.packages.get(upgrade.toKey)
    // When warning signs are compared, an upgrade to a version that was not fully checked says so on its line.
    const notFullyChecked = flagsCompared && !(wasFullyChecked(newVersion, 'malware') && wasFullyChecked(newVersion, 'registry'))
    return { ...upgrade, fixed: [], introduced: [], notFullyChecked }
  })
  const upgradeByKey = new Map()
  for (const upgrade of upgrades) {
    upgradeByKey.set(upgrade.fromKey, upgrade)
    upgradeByKey.set(upgrade.toKey, upgrade)
  }

  const result = { newProblems: [], fixed: [], unchanged: [], couldNotCompare: [], upgrades, flagsCompared, notes: [] }

  for (const problem of after.problems.values()) {
    const upgrade = upgradeByKey.get(problem.packageKey)
    if (before.problems.has(problem.key)) result.unchanged.push(problem)
    else if (upgrade?.toKey === problem.packageKey) upgrade.introduced.push(problem)
    else {
      // A warning sign or malware report that is "new" may only be new because the last scan could not check this package.
      const earlier = before.packages.get(problem.packageKey)
      const note = problem.kind !== 'vulnerability' && earlier && !wasFullyChecked(earlier, problem.kind === 'malware' ? 'malware' : 'registry')
        ? 'The previous scan did not fully check this package.' : null
      result.newProblems.push(note ? { ...problem, note } : problem)
    }
  }

  for (const problem of before.problems.values()) {
    if (after.problems.has(problem.key)) continue
    const upgrade = upgradeByKey.get(problem.packageKey)
    if (upgrade?.fromKey === problem.packageKey) {
      // Same rule as everywhere: a warning sign or malware report is "fixed" only if the NEW version was fully checked.
      const newVersion = after.packages.get(upgrade.toKey)
      if (problem.kind !== 'vulnerability' && !wasFullyChecked(newVersion, problem.kind === 'malware' ? 'malware' : 'registry')) {
        result.couldNotCompare.push({ ...problem, note: `The new version (${upgrade.to}) was not fully checked, so we cannot say the problem is gone.` })
      } else {
        upgrade.fixed.push(problem)
      }
      continue
    }
    const stillThere = after.packages.get(problem.packageKey)
    if (problem.kind === 'vulnerability') {
      result.fixed.push(stillThere ? problem : { ...problem, note: 'This package is no longer used.' })
    } else if (!stillThere) {
      result.fixed.push({ ...problem, note: 'This package is no longer used.' })
    } else if (wasFullyChecked(stillThere, problem.kind === 'malware' ? 'malware' : 'registry')) {
      result.fixed.push(problem)
    } else {
      result.couldNotCompare.push({ ...problem, note: 'This package was not fully checked this time, so we cannot say the problem is gone.' })
    }
  }

  result.scoreText = describeScoreChange(previous.summary.project_score, current.summary.project_score)
  if (!flagsCompared) {
    result.notes.push('Only known vulnerabilities were compared. One of the two scans did not run the warning-sign checks, so warning signs and malware reports cannot be called new or fixed.')
  }
  if (upgrades.length > 0) {
    result.notes.push('A package upgrade replaces one version with another, so its old problems are shown as fixed on the upgrade line and any problems of the new version as new.')
  }
  return result
}

// "lodash 4.17.15 to 4.17.21: 3 problems fixed" (and ", 1 new problem" when the new version has some).
export function upgradeSentence(upgrade) {
  const fixed = upgrade.fixed.length
  const introduced = upgrade.introduced.length
  let sentence = `${upgrade.name} ${upgrade.from} to ${upgrade.to}: ${fixed === 0 ? 'no problems fixed' : `${plural(fixed, 'problem', 'problems')} fixed`}`
  if (introduced > 0) sentence += `, ${plural(introduced, 'new problem', 'new problems')}`
  if (upgrade.notFullyChecked) sentence += '. The new version was not fully checked, so warning signs and malware reports could not be compared'
  return sentence
}
