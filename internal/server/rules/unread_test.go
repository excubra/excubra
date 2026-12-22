package rules

import (
	"testing"
	"time"
)

// Every rule that a part of a reading feeds knows when that part is missing; and
// what was read is judged, also where something else is missing.
func TestUnread(t *testing.T) {
	hours := func(h int) string { return now.Add(-time.Duration(h) * time.Hour).Format(time.RFC3339) }
	guest := func(more, backup string) string {
		return `{"guests":[{"id":101,"name":"fs01","node":"pve1","status":"running"` + more + `}],"backup":{"jobs_known":true,"jobs_total":1,"jobs_enabled":1,"coverage":"known","history_days":30,` + backup + `}}`
	}
	whole, partial := `"runs":"known","partial":false`, `"runs":"known","partial":true`
	failed := map[string]any{"failed_at": hours(30)}
	cases := []struct {
		name    string
		rule    string
		key     string
		was     map[string]any // the evidence of the open finding
		facts   string
		metrics map[string]float64
		want    bool
	}{
		{"everything was read", "fgt.admin_on_wan", "wan1", nil, `{"interfaces":[]}`, nil, false},
		{"interfaces", "fgt.admin_on_wan", "wan1", nil, `{"_unread":["interfaces"]}`, nil, true},
		{"what the interfaces allow", "fgt.admin_plaintext", "lan", nil, `{"_unread":["interface config"]}`, nil, true},
		{"something else", "fgt.admin_on_wan", "wan1", nil, `{"_unread":["licenses","log ips"]}`, nil, false},
		{"tunnels", "fgt.ipsec_down", "hq", nil, `{"_unread":["ipsec"]}`, nil, true},
		{"licence expired", "fgt.license_expired", "ips", nil, `{"_unread":["licenses"]}`, nil, true},
		{"licence expiring", "fgt.license_expiring", "ips", nil, `{"_unread":["licenses"]}`, nil, true},
		{"registration", "fgt.forticare", "", nil, `{"_unread":["licenses"]}`, nil, true},
		{"cluster mode", "fgt.ha_degraded", "", nil, `{"_unread":["ha"]}`, nil, true},
		{"members nobody counted, as an older agent says it too", "fgt.ha_degraded", "", nil, `{"ha_mode":"a-p"}`, nil, true},
		{"members counted", "fgt.ha_degraded", "", nil, `{"ha_mode":"a-p"}`, map[string]float64{"ha_peers": 2}, false},
		{"no cluster any more", "fgt.ha_degraded", "", nil, `{"ha_mode":"standalone"}`, nil, false},
		{"load", "fgt.memory_high", "", nil, `{"_unread":["resource usage"]}`, nil, true},
		{"settings", "fgt.admin_timeout", "", nil, `{"_unread":["system global"]}`, nil, true},
		{"a rule about the connector itself", "connector.unpinned", "", nil, `{"_unread":["interfaces","licenses"]}`, nil, false},

		{"quorum", "pve.no_quorum", "", nil, `{"_unread":["cluster status"]}`, nil, true},
		{"second factors", "pve.no_tfa", "root@pam", nil, `{"_unread":["users"]}`, nil, true},
		{"updates of this node", "pve.updates", "pve1", nil, `{"_unread":["updates@pve1"]}`, nil, true},
		{"updates of another", "pve.updates", "pve1", nil, `{"_unread":["updates@pve2"]}`, nil, false},
		{"disks of this node", "pve.disk_failing", "pve1 /dev/sda", nil, `{"_unread":["disks@pve1"]}`, nil, true},
		{"disks of another", "pve.disk_failing", "pve1 /dev/sda", nil, `{"_unread":["disks@pve10"]}`, nil, false},
		{"pools of this node", "pve.zfs_degraded", "pve2/tank", nil, `{"_unread":["zfs@pve2"]}`, nil, true},
		{"a node that answered", "pve.node_offline", "pve2", nil, `{"_unread":["zfs@pve2"]}`, nil, false},
		{"a storage that is away", "pve.storage_full", "nas", nil, `{"storages":[{"name":"nas","active":false}]}`, nil, true},
		{"a storage with room again", "pve.storage_full", "local@pve1", nil, `{"storages":[{"name":"local","node":"pve1","active":true,"used_pct":40}]}`, nil, false},
		{"a storage that was removed", "pve.storage_full", "nas", nil, `{"storages":[{"name":"local","node":"pve1","active":false}]}`, nil, false},

		{"jobs", "pve.backup_none", "", nil, `{"backup":{"jobs_known":false}}`, nil, true},
		{"a job was made", "pve.backup_none", "", nil, `{"backup":{"jobs_known":true,"jobs_enabled":1}}`, nil, false},
		{"coverage", "pve.backup_uncovered", "101", nil, guest(``, whole), nil, true},
		{"covered now", "pve.backup_uncovered", "101", nil, guest(`,"covered":true`, whole), nil, false},
		{"a guest that is gone", "pve.backup_uncovered", "999", nil, guest(``, whole), nil, false},

		{"the failure left the window, every run was read", "pve.backup_failed", "101", failed, guest(`,"covered":true`, whole), nil, false},
		{"logs are still coming in", "pve.backup_failed", "101", failed, guest(`,"covered":true`, partial), nil, true},
		{"no list of runs", "pve.backup_failed", "101", failed, guest(`,"covered":true`, `"runs":"unknown","partial":false`), nil, true},
		{"only a good run from before it is known", "pve.backup_failed", "101", failed, guest(`,"covered":true,"backup_ok":"`+hours(50)+`"`, partial), nil, true},
		{"a good run after it is known", "pve.backup_failed", "101", failed, guest(`,"covered":true,"backup_ok":"`+hours(6)+`"`, partial), nil, false},

		{"late, and runs are missing", "pve.backup_stale", "101", nil, guest(`,"covered":true`, partial), nil, true},
		{"late, and coverage is missing", "pve.backup_stale", "101", nil, guest(``, whole), nil, true},
		{"backed up since", "pve.backup_stale", "101", nil, guest(`,"covered":true,"backup_ok":"`+hours(6)+`"`, partial), nil, false},
		{"failed since", "pve.backup_stale", "101", nil, guest(`,"covered":true,"backup_failed":"`+hours(6)+`"`, partial), nil, false},
		{"in no job any more", "pve.backup_stale", "101", nil, guest(`,"covered":false`, partial), nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.rule+": "+tc.name, func(t *testing.T) {
			in := Input{Facts: facts(t, tc.facts), Metrics: tc.metrics, Now: now}
			if got := Unread(in, Finding{Rule: tc.rule, Key: tc.key, Evidence: tc.was}); got != tc.want {
				t.Fatalf("unread = %v, want %v", got, tc.want)
			}
		})
	}
}
