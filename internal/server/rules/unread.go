package rules

import (
	"strings"
	"time"
)

// Unread says whether a finding that is open could not be judged by this reading,
// because the part of the device it is about did not come. Such a finding is neither
// there nor gone: it stays as it is, with what a person said about it (ADR-0015 §8).
//
// The agent names those parts under "_unread" in the facts, "licenses" or
// "disks@pve1". An older agent does not; of its readings this knows what
// the facts say in other words: the state of the backups and of a storage, and the
// members of a cluster that nobody counted. Facts above what a reading may carry come
// as a note that they were too many, and that note judges nothing at all.
func Unread(in Input, f Finding) bool {
	if cut, _ := in.Facts["_truncated"].(bool); cut {
		return true
	}
	if IsForward(f.Rule) {
		return forwardUnread(in, f)
	}
	missing := unreadParts(in.Facts)
	switch f.Rule {
	case "fgt.admin_on_wan", "fgt.admin_plaintext":
		return missing["interfaces"] || missing["interface config"]
	case "fgt.ipsec_down":
		return missing["ipsec"]
	case "fgt.license_expired", "fgt.license_expiring", "fgt.forticare":
		return missing["licenses"]
	case "fgt.ha_degraded":
		_, counted := in.Metrics["ha_peers"]
		return missing["ha"] || inCluster(in.Facts) && !counted
	case "fgt.memory_high", "fgt.cpu_high":
		return missing["resource usage"]
	case "fgt.admin_timeout":
		return missing["system global"]
	case "pve.no_quorum":
		return missing["cluster status"]
	case "pve.no_tfa":
		return missing["users"]
	case "pve.updates":
		return missing["updates@"+f.Key]
	case "pve.disk_failing":
		node, _, _ := strings.Cut(f.Key, " ")
		return missing["disks@"+node]
	case "pve.zfs_degraded":
		node, _, _ := strings.Cut(f.Key, "/")
		return missing["zfs@"+node]
	case "pve.storage_full":
		for _, s := range list(in.Facts["storages"]) {
			if active, known := s["active"].(bool); known && !active && pveStorageKey(s) == f.Key {
				return true // it is there and does not answer: how full it is, nobody knows
			}
		}
	case "pve.backup_none", "pve.backup_uncovered", "pve.backup_failed", "pve.backup_stale":
		return pveBackupUnread(in, f, missing)
	}
	if strings.HasPrefix(f.Rule, "pbs.") {
		return pbsUnread(in, f, missing)
	}
	if strings.HasPrefix(f.Rule, "vmw.") {
		return vmwUnread(in, f, missing)
	}
	if strings.HasPrefix(f.Rule, "unifi.") {
		return unifiUnread(in, f, missing)
	}
	if strings.HasPrefix(f.Rule, "snmp.") {
		return snmpUnread(in, f, missing)
	}
	return false
}

func unreadParts(facts map[string]any) map[string]bool {
	out := map[string]bool{}
	parts, _ := facts["_unread"].([]any)
	for _, p := range parts {
		if s, _ := p.(string); s != "" {
			out[s] = true
		}
	}
	return out
}

// pveRunsMissing says whether there is a node whose list of backup runs is not there.
func pveRunsMissing(missing map[string]bool) bool {
	for p := range missing {
		if strings.HasPrefix(p, pveRunsOn) {
			return true
		}
	}
	return false
}

// pveRunsOn, followed by the name of a node, is the part "its list of backup runs".
const pveRunsOn = "backup runs@"

func pveBackupUnread(in Input, f Finding, missing map[string]bool) bool {
	b, _ := in.Facts["backup"].(map[string]any)
	if b == nil {
		return false
	}
	if f.Rule == "pve.backup_none" {
		known, _ := b["jobs_known"].(bool)
		return !known
	}
	var guest map[string]any
	for _, g := range list(in.Facts["guests"]) {
		if id, ok := number(g["id"]); ok && pveGuestKey(id) == f.Key {
			guest = g
		}
	}
	if guest == nil {
		return false // the list of guests is always read: this one is gone
	}
	covered, coverageKnown := guest["covered"].(bool)
	if f.Rule == "pve.backup_uncovered" {
		return !coverageKnown
	}
	runs, _ := b["runs"].(string)
	partial, _ := b["partial"].(bool)
	allRuns := runs == "known" && !partial && !pveRunsMissing(missing)
	// Where runs are missing, what is known can still end a finding: a good backup after
	// the failure, or one that is recent enough. A guest whose backup failed, or that no
	// job covers, is no longer merely late.
	okAt, hasOK := parseTime(guest["backup_ok"])
	if f.Rule == "pve.backup_failed" {
		failedAt, _ := parseTime(f.Evidence["failed_at"])
		return !allRuns && (!hasOK || !okAt.After(failedAt))
	}
	_, failed := parseTime(guest["backup_failed"])
	if failed || coverageKnown && !covered || hasOK && in.Now.Sub(okAt) <= PVEBackupStaleDays*24*time.Hour {
		return false
	}
	return !allRuns || !coverageKnown
}
