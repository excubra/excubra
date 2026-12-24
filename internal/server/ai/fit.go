package ai

import (
	"cmp"
	"encoding/json"
	"errors"
	"slices"
)

// A model in the house reads less at once than a provider's does. What does not fit is left
// out here, the least telling first, and the packet says how much: a server that is sent
// more than it can read drops the beginning without a word.

var errTooLong = errors.New("the situation does not fit into the model's context")

// PNotListed counts what a packet left out, so that a model takes nothing missing for
// something that is not there.
type PNotListed struct {
	Note     string `json:"note"`
	Devices  int    `json:"devices,omitempty"`
	Services int    `json:"services,omitempty"`
	Findings int    `json:"findings,omitempty"`
	Events   int    `json:"events,omitempty"`
	Texts    bool   `json:"long_texts_shortened,omitempty"`
}

const notListedNote = "Das Lagebild ist gekürzt. So viel gibt es noch, das hier nicht steht. Schließe aus dem Fehlen nichts."

func (pk *Packet) notListed() *PNotListed {
	if pk.NotListed == nil {
		pk.NotListed = &PNotListed{Note: notListedNote}
	}
	return pk.NotListed
}

// ids are the devices a model can name after reading the packet.
func (pk *Packet) ids() map[string]bool {
	out := map[string]bool{}
	for _, d := range pk.Devices {
		out[d.ID] = true
	}
	if pk.Outside != nil {
		out[pk.Outside.ID] = true
	}
	return out
}

// marshalInto cuts until it fits; room 0 is a model that reads all there is.
func marshalInto(v any, room int, cuts []func()) ([]byte, error) {
	for i := 0; ; i++ {
		b, err := json.Marshal(v)
		if err != nil || room == 0 || len(b) <= room {
			return b, err
		}
		if i == len(cuts) {
			return nil, errTooLong
		}
		cuts[i]()
	}
}

func fit(pk *Packet, room int) ([]byte, error) {
	texts := func(service, detail int) func() {
		return func() {
			pk.notListed().Texts = true
			each := func(d *PDevice) {
				for i := range d.Services {
					sv := &d.Services[i]
					sv.Banner, sv.Title = clip(sv.Banner, service), clip(sv.Title, service)
				}
			}
			for i := range pk.Devices {
				each(&pk.Devices[i])
			}
			if pk.Outside != nil {
				each(pk.Outside)
			}
			for i := range pk.Findings {
				pk.Findings[i].Detail = clip(pk.Findings[i].Detail, detail)
			}
		}
	}
	events := func(n int) func() {
		return func() { // the latest stay
			if cut := len(pk.Events) - n; cut > 0 {
				pk.notListed().Events += cut
				pk.Events = pk.Events[cut:]
			}
		}
	}
	devices := func(n int) func() {
		return func() {
			if len(pk.Devices) <= n {
				return
			}
			weight := pk.weight()
			slices.SortStableFunc(pk.Devices, func(a, b PDevice) int { return cmp.Compare(weight(b), weight(a)) })
			for _, d := range pk.Devices[n:] {
				pk.notListed().Devices++
				pk.NotListed.Services += len(d.Services)
			}
			pk.Devices = pk.Devices[:n]
		}
	}
	findings := func(n int) func() {
		return func() {
			if len(pk.Findings) <= n {
				return
			}
			slices.SortStableFunc(pk.Findings, func(a, b PFinding) int { return cmp.Compare(urgency(b), urgency(a)) })
			pk.notListed().Findings += len(pk.Findings) - n
			pk.Findings = pk.Findings[:n]
		}
	}
	facts := func() {
		for i := range pk.Connectors {
			if pk.Connectors[i].Facts != nil {
				pk.notListed().Texts = true
				pk.Connectors[i].Facts = nil
			}
		}
	}
	return marshalInto(pk, room, []func(){
		texts(80, 300), events(50), devices(120), findings(80), texts(40, 160), devices(80), events(25), findings(50),
		texts(0, 120), devices(50), findings(30), events(10), devices(30), facts, findings(20), devices(15), findings(12), devices(8), findings(6),
	})
}

// weight orders devices by how much there is to say about them: findings first, then what
// is watched or new, then what answers on a port. A device that is only there goes first.
func (pk *Packet) weight() func(PDevice) int {
	worst := map[string]int{}
	for _, f := range pk.Findings {
		worst[f.DeviceID] = max(worst[f.DeviceID], urgency(f))
	}
	return func(d PDevice) int {
		w := 100 * worst[d.ID]
		if d.Watched != "" {
			w += 50
		}
		if d.Gone == "" {
			w += 10
		}
		return w + min(len(d.Services), 9)
	}
}

func urgency(f PFinding) int {
	n := map[string]int{"high": 6, "medium": 4, "low": 2}[f.Severity]
	if f.Acked {
		n--
	}
	return n + 1
}

func fitLive(pk *LivePacket, room int) ([]byte, error) {
	network := func(n int) func() { // the ones something else in the packet speaks of come first; total stays
		return func() { pk.Network.Devices = pk.Network.Devices[:min(n, len(pk.Network.Devices))] }
	}
	alerts := func(n int) func() { return func() { pk.Alerts = pk.Alerts[:min(n, len(pk.Alerts))] } }
	before := func(n int) func() { return func() { pk.Before = pk.Before[:min(n, len(pk.Before))] } }
	events := func(n int) func() { return func() { pk.Events = pk.Events[max(0, len(pk.Events)-n):] } }
	judge := func(n int) func() {
		return func() {
			if cut := len(pk.Judge) - n; cut > 0 {
				pk.Omitted += cut
				pk.Judge = pk.Judge[:n]
			}
		}
	}
	sources := func(n int) func() { return func() { pk.Sources = pk.Sources[:min(n, len(pk.Sources))] } }
	ports := func() {
		for _, list := range [][]LDevice{pk.Sources, pk.Network.Devices} {
			for i := range list {
				list[i].Services = list[i].Services[:min(6, len(list[i].Services))]
				list[i].Findings = list[i].Findings[:min(3, len(list[i].Findings))]
			}
		}
	}
	return marshalInto(pk, room, []func(){
		network(30), events(40), alerts(30), before(20), ports, network(15), events(20), before(10), judge(20), alerts(15),
		sources(6), network(5), judge(12), events(10), before(5), alerts(8), sources(4), judge(8), network(0), events(5), before(2), alerts(3), judge(5), sources(3),
	})
}
