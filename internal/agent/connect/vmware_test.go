package connect

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/viico-labs/excubra/internal/server/rules"
	"github.com/viico-labs/excubra/internal/wire"
)

// fakeVMware is an ESXi host or a vCenter as far as the reader asks it. The shapes are
// those of the published API reference; every name and number is an example.
type fakeVMware struct {
	t       *testing.T
	srv     *httptest.Server
	mu      sync.Mutex
	about   string
	vcenter bool
	doc     string              // vimServiceVersions.xml
	objects map[string][]vmwObj // by type, "" for the root folder and what is only asked for rights
	may     map[string]bool     // HasPrivilegeOnEntity
	refuse  map[vmwMethod]string
	raw     map[vmwMethod]string // the answer as it is, instead of a good one
	missing map[string]bool      // properties the account does not get
	gone    map[string]bool      // types whose list is answered with a fault
	calls   map[vmwMethod]int
	asked   []string // properties
	open    int      // sessions
	agent   string   // the SOAPAction of the last call
}

type vmwObj struct {
	typ, id string
	props   map[string]string // the inside of <val>
}

const (
	vmwTestUser = "ex0"
	vmwTestPass = `Geheim<&>"1`
	vmwTestCred = `{"user":"ex0","password":"Geheim<&>\"1"}`

	vmwVersionsDoc = `<?xml version="1.0" encoding="UTF-8" ?><namespaces version="1.0"><namespace><name>urn:vim25</name><version>8.0.3.0</version>
<priorVersions><version>8.0.2.0</version><version>7.0.3.2</version><version>6.7</version><version>6.5</version><version>6.0</version><version>5.5</version><version>4.0</version></priorVersions></namespace></namespaces>`
)

func newFakeVMware(t *testing.T, vcenter bool) *fakeVMware {
	t.Helper()
	f := &fakeVMware{t: t, vcenter: vcenter, doc: vmwVersionsDoc, objects: map[string][]vmwObj{}, may: map[string]bool{}, refuse: map[vmwMethod]string{},
		raw: map[vmwMethod]string{}, missing: map[string]bool{}, gone: map[string]bool{}, calls: map[vmwMethod]int{}}
	f.about = `<name>VMware ESXi</name><vendor>VMware, Inc.</vendor><version>8.0.3</version><build>24022510</build><apiType>HostAgent</apiType><apiVersion>8.0.3.0</apiVersion>`
	if vcenter {
		f.about = `<name>VMware vCenter Server</name><version>8.0.3</version><build>24022515</build><apiType>VirtualCenter</apiType><apiVersion>8.0.3.0</apiVersion>`
	}
	f.role(-2)
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

// role gives the account these roles at the top.
func (f *fakeVMware) role(ids ...int) {
	f.objects["Folder"] = []vmwObj{{"Folder", "root", map[string]string{"effectiveRole": vmwInts(ids...)}}}
}

const vmwUnsaid = "-"

func vmwInts(ids ...int) string {
	s := ""
	for _, id := range ids {
		s += fmt.Sprintf("<int>%d</int>", id)
	}
	return s
}

func (f *fakeVMware) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Method == http.MethodGet && r.URL.Path == "/sdk/vimServiceVersions.xml" {
		if f.doc == "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = io.WriteString(w, f.doc)
		return
	}
	if r.Method != http.MethodPost || r.URL.Path != "/sdk" {
		f.t.Errorf("the reader asked with %s %s", r.Method, r.URL.Path)
	}
	var env struct {
		Body struct {
			Call struct {
				XMLName xml.Name
				This    vmwRef   `xml:"_this"`
				User    string   `xml:"userName"`
				Pass    string   `xml:"password"`
				Token   string   `xml:"token"`
				Type    string   `xml:"type"`
				Priv    []string `xml:"privId"`
				Session string   `xml:"sessionId"`
				Spec    struct {
					Type  string   `xml:"propSet>type"`
					Paths []string `xml:"propSet>pathSet"`
					Obj   vmwRef   `xml:"objectSet>obj"`
					View  string   `xml:"objectSet>selectSet>path"`
				} `xml:"specSet"`
				Max int `xml:"options>maxObjects"`
			} `xml:",any"`
		} `xml:"Body"`
	}
	if err := xml.NewDecoder(r.Body).Decode(&env); err != nil {
		f.t.Errorf("the request is no XML: %v", err)
	}
	call := env.Body.Call
	method := vmwMethod(call.XMLName.Local)
	f.calls[method]++
	f.agent = r.Header.Get("SOAPAction")
	if call.XMLName.Space != "urn:vim25" {
		f.t.Errorf("%s in the namespace %q", method, call.XMLName.Space)
	}
	if kind, no := f.refuse[method]; no {
		if kind == "" {
			panic(http.ErrAbortHandler) // the connection breaks
		}
		f.fault(w, kind)
		return
	}
	if raw, ok := f.raw[method]; ok {
		_, _ = io.WriteString(w, raw)
		return
	}
	_, err := r.Cookie("vmware_soap_session")
	if method != vmwContent && method != vmwLogin && err != nil {
		f.fault(w, "NotAuthenticated")
		return
	}
	switch method {
	case vmwContent:
		license := ""
		if !f.vcenter {
			license = `<licenseManager type="LicenseManager">ha-license-manager</licenseManager>`
		}
		f.answer(w, method, `<returnval><rootFolder type="Folder">root</rootFolder><propertyCollector type="PropertyCollector">pc</propertyCollector><viewManager type="ViewManager">vm</viewManager><about>`+
			f.about+`</about><sessionManager type="SessionManager">sm</sessionManager><authorizationManager type="AuthorizationManager">am</authorizationManager>`+license+`</returnval>`)
	case vmwLogin:
		if call.User != vmwTestUser || call.Pass != vmwTestPass {
			f.fault(w, "InvalidLogin")
			return
		}
		f.open++
		http.SetCookie(w, &http.Cookie{Name: "vmware_soap_session", Value: "sitzung-1", Path: "/", Secure: true, HttpOnly: true})
		f.answer(w, method, `<returnval><key>52b5c7d1</key><userName>ex0</userName><fullName>Lesezugang</fullName></returnval>`)
	case vmwLogout:
		f.open--
		f.answer(w, method, "")
	case vmwMay:
		if !f.vcenter {
			f.fault(w, "NotSupported") // "implemented only by vCenter Server"
			return
		}
		if call.Session != "52b5c7d1" {
			f.t.Errorf("asked for the session %q", call.Session)
		}
		out := ""
		for _, p := range call.Priv {
			out += fmt.Sprintf("<returnval>%v</returnval>", f.may[p])
		}
		f.answer(w, method, out)
	case vmwView:
		f.answer(w, method, `<returnval type="ContainerView">view-`+call.Type+`</returnval>`)
	case vmwRetrieve, vmwContinue:
		f.properties(w, method, call.Spec.Type, call.Spec.Obj, call.Spec.Paths, call.Max, call.Token)
	default:
		f.t.Errorf("the reader called %s", method)
		f.fault(w, "MethodNotFound")
	}
}

func (f *fakeVMware) answer(w http.ResponseWriter, method vmwMethod, inside string) {
	_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><soapenv:Body><`+
		string(method)+`Response xmlns="urn:vim25">`+inside+`</`+string(method)+`Response></soapenv:Body></soapenv:Envelope>`)
}

func (f *fakeVMware) fault(w http.ResponseWriter, kind string) {
	w.WriteHeader(http.StatusInternalServerError)
	_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><soapenv:Body><soapenv:Fault><faultcode>ServerFaultCode</faultcode><faultstring>Etwas ging mit ex0 schief.</faultstring><detail><`+
		kind+`Fault xmlns="urn:vim25" xsi:type="`+kind+`"></`+kind+`Fault></detail></soapenv:Fault></soapenv:Body></soapenv:Envelope>`)
}

// properties answers a question to the property collector, page by page.
func (f *fakeVMware) properties(w http.ResponseWriter, method vmwMethod, typ string, obj vmwRef, paths []string, most int, token string) {
	from := 0
	if token != "" { // "HostSystem|name,runtime|5|10"
		p := strings.Split(token, "|")
		typ, obj.ID, paths = p[0], p[1], strings.Split(p[2], ",")
		most, _ = strconv.Atoi(p[3])
		from, _ = strconv.Atoi(p[4])
	} else {
		f.asked = append(f.asked, paths...)
	}
	if f.gone[typ] {
		f.fault(w, "NoPermission")
		return
	}
	var rows []vmwObj
	switch {
	case !strings.HasPrefix(obj.ID, "view-"):
		for _, list := range f.objects {
			for _, o := range list {
				if o.id == obj.ID {
					rows = append(rows, o)
				}
			}
		}
	case typ == "ManagedEntity":
		for _, k := range []string{"HostSystem", "Datastore", "VirtualMachine"} {
			rows = append(rows, f.objects[k]...)
		}
	default:
		if obj.ID != "view-"+typ {
			f.t.Errorf("a view of %s is asked for %s", obj.ID, typ)
		}
		rows = f.objects[typ]
	}
	var b strings.Builder
	b.WriteString("<returnval>")
	if from+most < len(rows) {
		b.WriteString("<token>" + strings.Join([]string{typ, obj.ID, strings.Join(paths, ","), strconv.Itoa(most), strconv.Itoa(from + most)}, "|") + "</token>")
	}
	for _, o := range rows[min(from, len(rows)):min(from+most, len(rows))] {
		b.WriteString(`<objects><obj type="` + o.typ + `">` + o.id + `</obj>`)
		for _, p := range paths {
			v, ok := o.props[p]
			if p == "effectiveRole" && !ok {
				v, ok = vmwInts(-2), true
			}
			if v == vmwUnsaid {
				continue // no value, and no word about it
			}
			if ok && !f.missing[p] {
				b.WriteString(`<propSet><name>` + p + `</name><val xsi:type="etwas">` + v + `</val></propSet>`)
			}
		}
		for _, p := range paths {
			if f.missing[p] {
				b.WriteString(`<missingSet><path>` + p + `</path><fault><fault xsi:type="NoPermission"/><localizedMessage/></fault></missingSet>`)
			}
		}
		b.WriteString("</objects>")
	}
	b.WriteString("</returnval>")
	f.answer(w, method, b.String())
}

func (f *fakeVMware) add(typ, id string, props map[string]string) {
	f.objects[typ] = append(f.objects[typ], vmwObj{typ, id, props})
}

func vmwSensorXML(name, state string) string {
	return `<HostNumericSensorInfo><name>` + name + `</name><healthState><label>x</label><summary>y</summary><key>` + state + `</key></healthState><currentReading>4100</currentReading><unitModifier>-2</unitModifier><baseUnits>Watts</baseUnits><sensorType>power</sensorType></HostNumericSensorInfo>`
}

func (f *fakeVMware) host(id, name, version string, cpuMHz, memMB int, sensors string) {
	f.add("HostSystem", id, map[string]string{
		"name": name, "runtime.connectionState": "connected", "runtime.powerState": "poweredOn", "runtime.inMaintenanceMode": "false", "runtime.bootTime": "2026-10-01T04:12:33.123456Z",
		"summary.hardware":       `<vendor>Muster Systems</vendor><model>MS-2200</model><uuid>x</uuid><memorySize>274877906944</memorySize><cpuModel>Example CPU</cpuModel><cpuMhz>2400</cpuMhz><numCpuPkgs>2</numCpuPkgs><numCpuCores>32</numCpuCores><numCpuThreads>64</numCpuThreads><numNics>4</numNics><numHBAs>2</numHBAs>`,
		"summary.config.product": `<name>VMware ESXi</name><fullName>VMware ESXi ` + version + `</fullName><version>` + version + `</version><build>24022510</build><apiType>HostAgent</apiType>`,
		"summary.quickStats":     fmt.Sprintf("<overallCpuUsage>%d</overallCpuUsage><overallMemoryUsage>%d</overallMemoryUsage><uptime>3542400</uptime>", cpuMHz, memMB),
		"runtime.healthSystemRuntime.systemHealthInfo.numericSensorInfo": sensors,
		"runtime.healthSystemRuntime.hardwareStatusInfo":                 `<memoryStatusInfo><name>Memory</name><status><label>Green</label><summary>Physical element is functioning as expected</summary><key>Green</key></status></memoryStatusInfo>`,
	})
}

func (f *fakeVMware) store(id, name string, sizeGB, freeGB int, accessible bool) {
	f.add("Datastore", id, map[string]string{"name": name, "summary.type": "VMFS", "summary.capacity": strconv.Itoa(sizeGB << 30), "summary.freeSpace": strconv.Itoa(freeGB << 30),
		"summary.accessible": strconv.FormatBool(accessible), "summary.maintenanceMode": "normal"})
}

// guest is a virtual machine that runs, with the Tools and one card.
func (f *fakeVMware) guest(id, name, host, ip string, last byte) map[string]string {
	mac := fmt.Sprintf("02:00:5E:10:00:%02X", last)
	p := map[string]string{
		"name": name, "runtime.host": host, "runtime.powerState": "poweredOn", "runtime.connectionState": "connected", "summary.config.template": "false",
		"summary.config.guestFullName": "Microsoft Windows Server 2016 or later (64-bit)", "guest.guestFullName": "Microsoft Windows Server 2022 (64-bit)", "guest.toolsRunningStatus": "guestToolsRunning", "guest.ipAddress": ip,
		"guest.net": `<GuestNicInfo><network>LAN</network><ipAddress>` + ip + `</ipAddress><ipAddress>fe80::1</ipAddress><macAddress>` + mac + `</macAddress><connected>true</connected><deviceConfigId>4000</deviceConfigId></GuestNicInfo>` +
			`<GuestNicInfo><ipAddress>198.51.100.1</ipAddress><macAddress>02:00:5e:20:00:01</macAddress><connected>true</connected><deviceConfigId>-1</deviceConfigId></GuestNicInfo>`,
		"config.hardware.device": `<VirtualDevice xsi:type="VirtualIDEController"><key>200</key></VirtualDevice><VirtualDevice xsi:type="VirtualVmxnet3"><key>4000</key><macAddress>` + mac + `</macAddress></VirtualDevice>`,
	}
	f.add("VirtualMachine", id, p)
	return p
}

func vmwSnapXML(tag string, at time.Time, inside string) string {
	return `<` + tag + `><snapshot type="VirtualMachineSnapshot">s</snapshot><vm type="VirtualMachine">1</vm><name>vor Update von M. Muster</name><description>intern</description><id>1</id><createTime>` +
		at.Format(time.RFC3339Nano) + `</createTime><state>poweredOff</state>` + inside + `</` + tag + `>`
}

func vmwPair(key, typ, value string) string {
	return `<properties><key>` + key + `</key><value xsi:type="xsd:` + typ + `">` + value + `</value></properties>`
}

// singleHost is an ESXi host with four machines, one datastore that is nearly full, a
// power supply that failed and a paid licence.
func singleHost(t *testing.T) *fakeVMware {
	f := newFakeVMware(t, false)
	f.host("ha-host", "esx1.muster.example", "8.0.3", 15360, 131072,
		vmwSensorXML("Power Supply 1 --- Presence detected", "green")+vmwSensorXML("Power Supply 2 --- Failure detected", "red")+vmwSensorXML("Fan Block 1 Fan 3 --- Lower non-critical", "yellow")+
			vmwSensorXML("System Board 1 Ambient Temp", "green")+vmwSensorXML("BIOS Version 2.1", "unknown")+vmwSensorXML("VMware Rollup Health State", "red"))
	f.store("ds-1", "datastore1", 2000, 160, true)
	f.store("ds-2", "nas-iso", 4000, 3000, true)
	f.guest("1", "dc1", "ha-host", "192.0.2.10", 1)
	fs := f.guest("2", "fileserver", "ha-host", "192.0.2.11", 2)
	fs["snapshot.rootSnapshotList"] = vmwSnapXML("VirtualMachineSnapshotTree", pveNow.Add(-40*24*time.Hour), vmwSnapXML("childSnapshotList", pveNow.Add(-2*24*time.Hour), ""))
	linux := f.guest("3", "telefonie", "ha-host", "192.0.2.12", 3)
	linux["guest.toolsRunningStatus"], linux["guest.guestFullName"] = "guestToolsNotRunning", ""
	linux["summary.config.guestFullName"] = "Debian GNU/Linux 12 (64-bit)"
	delete(linux, "guest.net")
	delete(linux, "guest.ipAddress")
	off := f.guest("4", "alt%2ferp", "ha-host", "192.0.2.13", 4)
	off["runtime.powerState"] = "poweredOff"
	delete(off, "guest.net")
	delete(off, "guest.ipAddress")
	f.add("LicenseManager", "ha-license-manager", map[string]string{
		"evaluation": vmwPair("expirationHours", "long", "0") + vmwPair("expirationMinutes", "int", "0"),
		"licenses": `<LicenseManagerLicenseInfo><licenseKey>AAAAA-BBBBB-CCCCC-DDDDD-EEEEE</licenseKey><editionKey>esx.enterprisePlus.cpuPackage</editionKey><name>vSphere 8 Enterprise Plus</name><total>0</total>` +
			vmwPair("expirationDate", "dateTime", "2027-03-31T00:00:00Z") + `</LicenseManagerLicenseInfo>`,
	})
	return f
}

func (f *fakeVMware) target(state map[string]string) Target {
	return Target{URL: f.srv.URL, Secret: []byte(vmwTestCred), Client: f.srv.Client(), State: state, Now: pveNow}
}

// read runs the reader once, the way the runner does.
func (f *fakeVMware) read(target Target) (map[string]any, map[string]float64, error) {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), readTimeout)
	defer cancel()
	rd, err := vmware{}.Read(ctx, target)
	f.mu.Lock()
	open := f.open
	f.mu.Unlock()
	if open != 0 && f.refuse[vmwLogout] == "" {
		f.t.Errorf("%d sessions are left open", open)
	}
	if err != nil {
		if strings.Contains(err.Error(), "Geheim") {
			f.t.Fatalf("the password is in the error: %v", err)
		}
		return nil, nil, err
	}
	b, err := json.Marshal(rd.Facts)
	if err != nil {
		f.t.Fatal(err)
	}
	if len(b) > wire.MaxConnectorFactsSize {
		f.t.Fatalf("the facts are %d bytes, the runner would drop them whole", len(b))
	}
	var facts map[string]any
	if err := json.Unmarshal(b, &facts); err != nil {
		f.t.Fatal(err)
	}
	return facts, rd.Metrics, nil
}

func (f *fakeVMware) mustRead() (map[string]any, map[string]float64) {
	f.t.Helper()
	facts, metrics, err := f.read(f.target(map[string]string{}))
	if err != nil {
		f.t.Fatal(err)
	}
	return facts, metrics
}

// vmwRow is the one of a list with this name.
func vmwRow(t *testing.T, facts map[string]any, list, name string) map[string]any {
	t.Helper()
	rows, _ := facts[list].([]any)
	for _, r := range rows {
		if m := r.(map[string]any); m["name"] == name {
			return m
		}
	}
	t.Fatalf("no %s in %s: %v", name, list, facts[list])
	return nil
}

func TestVMwareReadsAHost(t *testing.T) {
	f := singleHost(t)
	facts, metrics := f.mustRead()
	if facts["product"] != "VMware ESXi" || facts["version"] != "8.0.3" || facts["build"] != "24022510" || facts["vcenter"] != false || facts["host"] != "esx1.muster.example" {
		t.Errorf("about: %v", facts)
	}
	if facts["_unread"] != nil || facts["problems"] != nil {
		t.Errorf("everything answered, and still: %v %v", facts["_unread"], facts["problems"])
	}
	h := vmwRow(t, facts, "hosts", "esx1.muster.example")
	if h["model"] != "Muster Systems MS-2200" || h["cores"] != 32.0 || h["mem_gb"] != 256.0 || h["state"] != "connected" || h["boot"] != "2026-10-01T04:12:00Z" || h["sensors"] != 6.0 {
		t.Errorf("host: %v", h)
	}
	// what a sensor reads stands behind the dashes and is not part of its name; the sum
	// of all sensors says nothing beside the ones it sums up
	if got := fmt.Sprint(h["sensors_bad"]); got != "[map[name:Power Supply 2 state:red] map[name:Fan Block 1 Fan 3 state:yellow]]" {
		t.Errorf("sensors: %s", got)
	}
	ds := facts["datastores"].([]any)
	if first := ds[0].(map[string]any); len(ds) != 2 || first["name"] != "datastore1" || first["used_pct"] != 92.0 || first["size_gb"] != 2000.0 || first["type"] != "VMFS" || first["accessible"] != true {
		t.Errorf("datastores, the fullest first: %v", ds)
	}
	fs := vmwRow(t, facts, "guests", "fileserver")
	if fs["id"] != 2.0 || fs["kind"] != "vmware" || fs["node"] != "esx1.muster.example" || fs["status"] != "running" || fs["snapshots"] != 2.0 || fs["snapshot_oldest"] != "2026-10-02T09:00:00Z" || fs["tools"] != "running" ||
		fs["os"] != "Microsoft Windows Server 2022 (64-bit)" || fmt.Sprint(fs["mac"], fs["ip"]) != "[02:00:5e:10:00:02] [192.0.2.11]" {
		t.Errorf("guest: %v", fs)
	}
	if tel := vmwRow(t, facts, "guests", "telefonie"); tel["tools"] != "stopped" || tel["os"] != "Debian GNU/Linux 12 (64-bit)" || tel["ip"] != nil || fmt.Sprint(tel["mac"]) != "[02:00:5e:10:00:03]" {
		t.Errorf("a guest without the Tools: %v", tel)
	}
	if off := vmwRow(t, facts, "guests", "alt/erp"); off["status"] != "stopped" || off["tools"] != nil {
		t.Errorf("a guest that is off: %v", off)
	}
	if l := facts["license"].(map[string]any); l["name"] != "vSphere 8 Enterprise Plus" || l["evaluation"] != false || l["ends"] != "2027-03-31" || l["ended"] != nil {
		t.Errorf("licence: %v", l)
	}
	want := map[string]float64{"cpu_pct": 20, "mem_pct": 50, "node_cpu_pct.esx1.muster.example": 20, "node_mem_pct.esx1.muster.example": 50, "storage_max_pct": 92, "storage_pct.datastore1": 92, "storage_pct.nas-iso": 25,
		"guests": 4, "guests_running": 3, "nodes": 1, "nodes_online": 1}
	if !maps.Equal(metrics, want) {
		t.Errorf("metrics\n got %v\nwant %v", metrics, want)
	}

	// nothing personal and no licence key: neither asked for nor passed on
	b, _ := json.Marshal(facts)
	for _, no := range []string{"AAAAA", "Muster von", "M. Muster", "intern", "198.51.100.1", "02:00:5e:20", vmwTestUser + `"`} {
		if strings.Contains(string(b), no) {
			t.Errorf("%q is in the facts: %s", no, b)
		}
	}
	for _, p := range f.asked {
		if strings.Contains(p, "annotation") || p == "summary" || p == "config" || p == "guest" || p == "runtime" {
			t.Errorf("the reader asks for %q", p)
		}
	}
	if f.agent != `"urn:vim25/6.5"` {
		t.Errorf("asked in the version %s", f.agent)
	}
	if f.calls[vmwLogin] != 1 || f.calls[vmwLogout] != 1 || f.calls[vmwMay] != 0 {
		t.Errorf("calls: %v", f.calls)
	}
}

func vCenter(t *testing.T) *fakeVMware {
	f := newFakeVMware(t, true)
	f.host("host-10", "esx1.muster.example", "8.0.3", 7680, 65536, vmwSensorXML("Fan 1", "green"))
	f.host("host-11", "esx2.muster.example", "7.0.3", 7680, 65536, "")
	f.host("host-12", "esx3.muster.example", "8.0.3", 7680, 65536, vmwSensorXML("Fan 1", "red"))
	away := f.objects["HostSystem"][2].props
	away["runtime.connectionState"] = "notResponding"
	delete(f.objects["HostSystem"][1].props, "runtime.healthSystemRuntime.systemHealthInfo.numericSensorInfo")
	delete(f.objects["HostSystem"][1].props, "runtime.healthSystemRuntime.hardwareStatusInfo")
	f.store("datastore-1", "datastore1", 1000, 500, true)
	f.store("datastore-2", "datastore1", 1000, 400, true)
	f.store("datastore-3", "san-archiv", 9000, 0, false)
	f.guest("vm-101", "dc1", "host-10", "192.0.2.10", 1)
	f.guest("vm-102", "erp", "host-11", "192.0.2.11", 2)["runtime.connectionState"] = "disconnected"
	f.guest("vm-103", "vorlage", "host-10", "192.0.2.12", 3)["summary.config.template"] = "true"
	return f
}

func TestVMwareReadsAVCenter(t *testing.T) {
	f := vCenter(t)
	facts, metrics := f.mustRead()
	if facts["product"] != "VMware vCenter Server" || facts["vcenter"] != true || facts["host"] != nil || facts["license"] != nil || facts["hosts_total"] != 3.0 {
		t.Errorf("about: %v", facts)
	}
	if first := facts["hosts"].([]any)[0].(map[string]any); first["name"] != "esx3.muster.example" || first["state"] != "notResponding" || first["sensors_bad"] != nil {
		t.Errorf("the host that is away comes first, without its old sensors: %v", first)
	}
	if got := fmt.Sprint(facts["_unread"]); got != "[sensors@esx2.muster.example sensors@esx3.muster.example]" {
		t.Errorf("unread: %s", got)
	}
	// two datastores of the same name in two data centres stay two
	if s := facts["datastores"].([]any); s[0].(map[string]any)["name"] != "san-archiv" || s[0].(map[string]any)["used_pct"] != nil || s[1].(map[string]any)["name"] != "datastore1 (datastore-2)" {
		t.Errorf("datastores: %v", s)
	}
	if g := vmwRow(t, facts, "guests", "erp"); g["id"] != 102.0 || g["node"] != "esx2.muster.example" || g["state"] != "disconnected" {
		t.Errorf("guest: %v", g)
	}
	if facts["guests_total"] != 2.0 || facts["templates"] != 1.0 {
		t.Errorf("a template is no guest: %v %v", facts["guests_total"], facts["templates"])
	}
	// a host that is away does not count into the use of the others
	if metrics["cpu_pct"] != 10 || metrics["nodes"] != 3 || metrics["nodes_online"] != 2 || metrics["storage_max_pct"] != 60 {
		t.Errorf("metrics: %v", metrics)
	}
	if _, ok := metrics["node_cpu_pct.esx3.muster.example"]; ok {
		t.Error("the use of a host nobody can ask")
	}
	if f.calls[vmwMay] != 1 {
		t.Errorf("a vCenter is asked by name what the account may do: %v", f.calls)
	}
}

func TestVMwareRefusesAnAccountThatMayMore(t *testing.T) {
	const roles = `<AuthorizationRole><roleId>-1</roleId><system>true</system><name>Admin</name><privilege>System.Anonymous</privilege><privilege>System.Read</privilege><privilege>System.View</privilege><privilege>Alarm.Create</privilege><privilege>Host.Config.Settings</privilege><privilege>Datastore.DeleteFile</privilege><privilege>VirtualMachine.Interact.PowerOff</privilege><privilege>Global.Settings</privilege></AuthorizationRole>
<AuthorizationRole><roleId>10</roleId><system>false</system><name>Lesen (Kopie)</name><privilege>System.Anonymous</privilege><privilege>System.Read</privilege><privilege>System.View</privilege></AuthorizationRole>
<AuthorizationRole><roleId>11</roleId><system>false</system><name>Bediener</name><privilege>System.Anonymous</privilege><privilege>System.Read</privilege><privilege>System.View</privilege><privilege>VirtualMachine.Interact.PowerOff</privilege></AuthorizationRole>`
	for name, c := range map[string]struct {
		vcenter bool
		setup   func(f *fakeVMware)
		want    string // empty: it is read
	}{
		"an administrator on a host": {setup: func(f *fakeVMware) { f.role(-1) },
			want: "the account may do more than look (VirtualMachine.Interact.PowerOff, Host.Config.Settings, Datastore.DeleteFile, 2 more): it is not used; give it the role Read-only and nothing else"},
		"an operator of one machine":          {setup: func(f *fakeVMware) { f.objects["VirtualMachine"][2].props["effectiveRole"] = vmwInts(-2, 11) }, want: "(VirtualMachine.Interact.PowerOff)"},
		"a role of their own that only looks": {setup: func(f *fakeVMware) { f.role(10) }},
		"a role nobody explains":              {setup: func(f *fakeVMware) { f.role(77) }, want: "the host does not say what it may do: it is not used"},
		"the roles are not shown":             {setup: func(f *fakeVMware) { f.role(10); f.missing["roleList"] = true }, want: "the host does not say what it may do: it is not used"},
		"the rights are not shown":            {setup: func(f *fakeVMware) { f.missing["effectiveRole"] = true }, want: "the host does not say it for every object, so it is not used"},
		"one object says nothing":             {setup: func(f *fakeVMware) { f.objects["VirtualMachine"][1].props["effectiveRole"] = vmwUnsaid }, want: "the host does not say it for every object, so it is not used"},
		"a role that is no number":            {setup: func(f *fakeVMware) { f.objects["Folder"][0].props["effectiveRole"] = "<int>alles</int>" }, want: "so it is not used"},
		"no role at all": {setup: func(f *fakeVMware) {
			f.role(-5)
			for _, list := range f.objects {
				for _, o := range list {
					o.props["effectiveRole"] = vmwInts(-5)
				}
			}
		}, want: "the account sees nothing: give it the role Read-only at the top"},
		"a global permission on a vCenter": {vcenter: true, setup: func(f *fakeVMware) { f.may["Datastore.DeleteFile"] = true }, want: "(Datastore.DeleteFile): it is not used"},
		"a vCenter that does not say":      {vcenter: true, setup: func(f *fakeVMware) { f.refuse[vmwMay] = "NoPermission" }, want: "what the account may do: HasPrivilegeOnEntity: NoPermission"},
		"a vCenter that says half": {vcenter: true, setup: func(f *fakeVMware) {
			f.raw[vmwMay] = `<e:Envelope xmlns:e="x"><e:Body><HasPrivilegeOnEntityResponse xmlns="urn:vim25"><returnval>false</returnval></HasPrivilegeOnEntityResponse></e:Body></e:Envelope>`
		}, want: "the vCenter did not say"},
	} {
		t.Run(name, func(t *testing.T) {
			f := singleHost(t)
			if c.vcenter {
				f = vCenter(t)
			}
			f.add("AuthorizationManager", "am", map[string]string{"roleList": roles})
			c.setup(f)
			_, _, err := f.read(f.target(map[string]string{}))
			if c.want == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want %q", err, c.want)
			}
			// nothing was read before the answer
			for _, p := range f.asked {
				if p != "effectiveRole" && p != "roleList" {
					t.Errorf("read %q with an account that is not used", p)
				}
			}
			if f.calls[vmwLogout] != 1 {
				t.Error("not logged out")
			}
		})
	}
}

func TestVMwareCredential(t *testing.T) {
	f := singleHost(t)
	for cred, want := range map[string]string{
		`{"user":"root","password":"x"}`:                         "an administrator's login is refused",
		`{"user":"ROOT","password":"x"}`:                         "an administrator's login is refused",
		`{"user":"administrator@vsphere.local","password":"x"}`:  "an administrator's login is refused",
		`{"user":"VSPHERE.LOCAL\\Administrator","password":"x"}`: "an administrator's login is refused",
		`{"user":"ex0"}`:                          "credential needs user and password",
		`{"password":"x"}`:                        "credential needs user and password",
		`{"user":"ex0\u0000</x>","password":"x"}`: "credential needs user and password",
		`Geheim`: "credential needs user and password",
		`{"user":"ex0","password":"falsch-ex0-1"}`: ErrAuth.Error(),
	} {
		target := f.target(map[string]string{})
		target.Secret = []byte(cred)
		_, _, err := f.read(target)
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "falsch") {
			t.Errorf("%s: %v, want %q", cred, err, want)
		}
	}
	if f.calls[vmwLogin] != 1 {
		t.Errorf("%d logins, only one of these is worth asking the host", f.calls[vmwLogin])
	}
	target := f.target(nil)
	target.URL = strings.Replace(f.srv.URL, "https://", "http://", 1)
	if _, _, err := f.read(target); err == nil || err.Error() != "VMware is read over https only" {
		t.Errorf("plain http: %v", err)
	}
}

// A password that is wrong must not lock the account, whatever the pace of the loop.
func TestVMwareDoesNotLockTheAccount(t *testing.T) {
	f := singleHost(t)
	state := map[string]string{}
	at := func(after time.Duration, cred string) error {
		target := f.target(state)
		target.Now, target.Secret = pveNow.Add(after), []byte(cred)
		_, _, err := f.read(target)
		return err
	}
	const wrong = `{"user":"ex0","password":"falsch"}`
	texts := map[string]bool{}
	for m := time.Duration(0); m < 48*time.Hour; m += time.Minute {
		err := at(m, wrong)
		if !errors.Is(err, ErrAuth) {
			t.Fatalf("after %v: %v", m, err)
		}
		texts[err.Error()] = true
	}
	if f.calls[vmwLogin] != 2 {
		t.Fatalf("%d wrong passwords in two days, most hosts lock after five and some after three", f.calls[vmwLogin])
	}
	if len(texts) != 2 {
		t.Errorf("the text changes while nothing happens: %v", texts)
	}
	// what is remembered is no password and nothing made of it
	if s := fmt.Sprint(state); strings.Contains(s, "falsch") || len(s) > 80 {
		t.Errorf("state: %s", s)
	}

	// the clock was set back: wait no longer than usual
	state = map[string]string{vmwRefusedKey: fmt.Sprintf(`{"at":%d,"n":1}`, pveNow.Add(90*24*time.Hour).Unix())}
	if err := at(0, vmwTestCred); err != nil {
		t.Errorf("after the clock was set back: %v", err)
	}
	if state[vmwRefusedKey] != "" {
		t.Errorf("a good login ends the counting: %v", state)
	}

	// what is not the password's fault does not count
	for _, kind := range []string{"NoPermission", "SystemError"} {
		f.refuse[vmwLogin] = kind
		for range 5 {
			if err := at(0, vmwTestCred); err == nil || errors.Is(err, ErrAuth) || strings.Contains(err.Error(), "Etwas") {
				t.Errorf("login answered with %q: %v", kind, err)
			}
		}
	}
	delete(f.refuse, vmwLogin)
	if err := at(0, vmwTestCred); err != nil {
		t.Errorf("and then it answers again: %v", err)
	}
}

// A refusal may come after the time is up, or say nothing about why. Whether the password
// was wrong nobody knows then, so it is not sent again and again, and never given up.
func TestVMwareLoginWithoutAnAnswer(t *testing.T) {
	for name, set := range map[string]func(f *fakeVMware){
		"the connection breaks": func(f *fakeVMware) { f.refuse[vmwLogin] = "" },
		"a fault without a reason": func(f *fakeVMware) {
			f.raw[vmwLogin] = `<e:Envelope xmlns:e="x"><e:Body><e:Fault><faultstring>Etwas ging mit ex0 schief.</faultstring></e:Fault></e:Body></e:Envelope>`
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, state := singleHost(t), map[string]string{}
			set(f)
			for m := time.Duration(0); m < 6*time.Hour; m += 5 * time.Minute {
				target := f.target(state)
				target.Now = pveNow.Add(m)
				if _, _, err := f.read(target); err == nil || strings.Contains(err.Error(), "Etwas") || errors.Is(err, ErrAuth) {
					t.Fatalf("after %v: %v", m, err)
				}
			}
			if f.calls[vmwLogin] != 6 {
				t.Fatalf("%d logins in six hours, want one an hour", f.calls[vmwLogin])
			}
			clear(f.refuse)
			clear(f.raw)
			target := f.target(state)
			target.Now = pveNow.Add(7 * time.Hour)
			if _, _, err := f.read(target); err != nil || state[vmwRefusedKey] != "" {
				t.Errorf("and then it answers: %v, %v", err, state)
			}
		})
	}
	// some hosts name the reason only in the element
	f, state := singleHost(t), map[string]string{}
	f.raw[vmwLogin] = `<e:Envelope xmlns:e="x"><e:Body><e:Fault><faultstring>x</faultstring><detail><InvalidLoginFault xmlns="urn:vim25"/></detail></e:Fault></e:Body></e:Envelope>`
	if _, _, err := f.read(f.target(state)); !errors.Is(err, ErrAuth) || vmwRefused(state).N != 1 {
		t.Errorf("not taken for a refusal: %v, %v", err, state)
	}
}

// Two connectors with one account, or one that is paused and resumed: what a device
// refused is counted for all of them together.
func TestVMwareTwoConnectorsOneAccount(t *testing.T) {
	f, all := singleHost(t), &Logins{}
	try := func(m time.Duration, cred string) error {
		target := f.target(map[string]string{}) // each without a memory of its own
		target.Now, target.Secret, target.Logins = pveNow.Add(m), []byte(cred), all
		_, _, err := f.read(target)
		return err
	}
	for m := time.Duration(0); m < 15*time.Minute; m += time.Minute {
		if err := try(m, `{"user":"EX0","password":"falsch"}`); err == nil {
			t.Fatal("read with a wrong password")
		}
	}
	if f.calls[vmwLogin] != 2 {
		t.Fatalf("%d wrong passwords in a quarter of an hour", f.calls[vmwLogin])
	}
	if err := try(16*time.Minute, vmwTestCred); !errors.Is(err, errVMWRest) {
		t.Errorf("the right one has to wait as well, nobody can tell: %v", err)
	}
	for m := 22 * time.Minute; m < time.Hour; m += time.Minute {
		if err := try(m, vmwTestCred); err != nil {
			t.Fatalf("after the rest a good login goes through, and does not count: %v", err)
		}
	}
}

// A sensor that was red and now says nothing is not repaired: the host's management
// restarts, and for a while everything is "unknown" or not in the list.
func TestVMwareSilentSensors(t *testing.T) {
	const numeric, status = "runtime.healthSystemRuntime.systemHealthInfo.numericSensorInfo", "runtime.healthSystemRuntime.hardwareStatusInfo"
	unknown := vmwSensorXML("Power Supply 2 --- Failure detected", "unknown") + vmwSensorXML("Fan Block 1 Fan 3 --- x", "unknown") + vmwSensorXML("VMware Rollup Health State", "unknown")
	for name, hush := range map[string]func(p map[string]string){
		"all unknown":      func(p map[string]string) { p[numeric] = unknown },
		"both lists empty": func(p map[string]string) { p[numeric], p[status] = "", "" },
		"one list missing": func(p map[string]string) { delete(p, numeric) },
	} {
		t.Run(name, func(t *testing.T) {
			f, state := singleHost(t), map[string]string{}
			at := func(m time.Duration) string {
				target := f.target(state)
				target.Now = pveNow.Add(m)
				facts, _, err := f.read(target)
				if err != nil {
					t.Fatal(err)
				}
				return fmt.Sprint(facts[unreadKey])
			}
			if got := at(0); got != "<nil>" {
				t.Fatalf("unread: %s", got)
			}
			props := f.objects["HostSystem"][0].props
			was := props[numeric]
			hush(props)
			const want = "[sensor@esx1.muster.example/Fan Block 1 Fan 3 sensor@esx1.muster.example/Power Supply 2 sensor@esx1.muster.example/VMware Rollup Health State]"
			for _, m := range []time.Duration{5 * time.Minute, 10 * time.Minute, 23 * time.Hour} {
				if got := at(m); got != want {
					t.Fatalf("after %v: %s", m, got)
				}
			}
			if got := at(25 * time.Hour); got != "<nil>" {
				t.Errorf("a day later the part is out: %s", got)
			}
			props[numeric] = strings.ReplaceAll(was, "red", "green")
			if got := at(26 * time.Hour); got != "<nil>" {
				t.Errorf("repaired: %s", got)
			}
		})
	}
}

// An account that lost its role on the folder of the machines sees no machines. That is
// not the same as there being none.
func TestVMwareNothingLeftToSee(t *testing.T) {
	f, state := singleHost(t), map[string]string{}
	at := func(d time.Duration) map[string]any {
		target := f.target(state)
		target.Now = pveNow.Add(d)
		facts, _, err := f.read(target)
		if err != nil {
			t.Fatal(err)
		}
		return facts
	}
	at(0)
	f.objects["VirtualMachine"], f.objects["Datastore"] = nil, nil
	facts := at(time.Hour)
	if _, there := facts["guests"]; there || fmt.Sprint(facts[unreadKey]) != "[datastores guests]" || !strings.Contains(fmt.Sprint(facts["problems"]), "does it still have the role Read-only") {
		t.Fatalf("taken for none: %v", facts)
	}
	for _, d := range []time.Duration{8, 9} {
		facts = at(d * 24 * time.Hour)
		if g, there := facts["guests"].([]any); !there || len(g) != 0 || facts[unreadKey] != nil {
			t.Errorf("a week later there are none: %v", facts)
		}
	}
}

// Saved anew, a credential is tried at once, even if it is the same one: somebody may
// have changed the account instead.
func TestVMwareNewCredentialStartsOver(t *testing.T) {
	f := singleHost(t)
	r := testRunner()
	cfg := wire.ConnectorConfig{ID: "con_v", DeviceID: "dev_v", Kind: wire.ConnectorVMware, URL: f.srv.URL, Sealed: `{"user":"ex0","password":"falsch"}`, Version: "v1"}
	r.Apply([]wire.ConnectorConfig{cfg})
	for range 4 {
		r.ReadOnce(context.Background(), cfg)
	}
	if rep, _ := r.Latest("con_v"); rep.OK || !strings.Contains(rep.Error, "so that the account is not locked") || f.calls[vmwLogin] != 1 {
		t.Fatalf("%d logins: %+v", f.calls[vmwLogin], rep)
	}
	// another interval is no new credential
	cfg.IntervalS, cfg.Version = 600, "v2"
	r.Apply([]wire.ConnectorConfig{cfg})
	r.ReadOnce(context.Background(), cfg)
	if f.calls[vmwLogin] != 1 {
		t.Fatal("a new interval made it try again")
	}
	cfg.Sealed, cfg.Version = vmwTestCred, "v3"
	r.Apply([]wire.ConnectorConfig{cfg})
	r.ReadOnce(context.Background(), cfg)
	if rep, _ := r.Latest("con_v"); !rep.OK || rep.Facts == nil || f.calls[vmwLogin] != 2 {
		t.Fatalf("%d logins: %+v", f.calls[vmwLogin], rep)
	}
}

func TestVMwareThroughTheRunner(t *testing.T) {
	f := singleHost(t)
	r := testRunner()
	now := pveNow
	r.Now = func() time.Time { return now }
	cfg := wire.ConnectorConfig{ID: "con_v", DeviceID: "dev_v", Kind: wire.ConnectorVMware, URL: f.srv.URL + "/ui/#/login", Sealed: vmwTestCred, Version: "v1"}
	r.ReadOnce(context.Background(), cfg)
	if rep, _ := r.Latest("con_v"); !rep.OK || len(rep.TLSFingerprint) != 64 {
		t.Fatalf("reading: %+v", rep)
	}
	r.Reports()
	r.Ack()
	// five minutes later: more to do, a little more on the disk, the same machines
	now = now.Add(5 * time.Minute)
	h := f.objects["HostSystem"][0].props
	h["summary.quickStats"] = "<overallCpuUsage>30720</overallCpuUsage><overallMemoryUsage>131000</overallMemoryUsage><uptime>3542700</uptime>"
	f.objects["Datastore"][0].props["summary.freeSpace"] = strconv.Itoa(159 << 30)
	r.ReadOnce(context.Background(), cfg)
	if reps := r.Reports(); reps[0].Facts != nil {
		t.Fatalf("nothing happened, and the facts travel again: %s", reps[0].Facts)
	}
	if rep, _ := r.Latest("con_v"); rep.Metrics["cpu_pct"] != 40 || rep.Metrics["storage_max_pct"] != 92.1 {
		t.Fatalf("what moves is a metric: %v", rep.Metrics)
	}
}

func TestVMwareSaysWhatItCouldNotRead(t *testing.T) {
	f := singleHost(t)
	f.gone["Datastore"], f.gone["VirtualMachine"], f.gone["LicenseManager"] = true, true, true
	facts, metrics := f.mustRead()
	if got := fmt.Sprint(facts["_unread"]); got != "[datastores guests license]" {
		t.Errorf("unread: %s", got)
	}
	if got := fmt.Sprint(facts["problems"]); got != "[datastores: not permitted guests: not permitted license: not permitted]" {
		t.Errorf("problems: %s", got)
	}
	// a list nobody has is not an empty one
	for _, k := range []string{"datastores", "guests", "guests_total", "license"} {
		if _, there := facts[k]; there {
			t.Errorf("%s is in the facts: %v", k, facts[k])
		}
	}
	if _, there := metrics["guests_running"]; there || metrics["nodes"] != 1 {
		t.Errorf("metrics: %v", metrics)
	}

	f = singleHost(t)
	f.missing["snapshot.rootSnapshotList"] = true
	f.missing["runtime.healthSystemRuntime.systemHealthInfo.numericSensorInfo"] = true
	delete(f.objects["HostSystem"][0].props, "runtime.healthSystemRuntime.hardwareStatusInfo")
	delete(f.objects["Datastore"][1].props, "summary.accessible")
	f.guest("ha-seltsam", "x", "ha-host", "192.0.2.99", 99)
	facts, _ = f.mustRead()
	if got := fmt.Sprint(facts["_unread"]); got != "[datastores guests sensors@esx1.muster.example snapshots]" {
		t.Errorf("unread: %s", got)
	}
	if len(facts["guests"].([]any)) != 4 || len(facts["datastores"].([]any)) != 1 {
		t.Errorf("what came stays: %v", facts)
	}

	f = singleHost(t)
	f.gone["HostSystem"] = true
	if _, _, err := f.read(f.target(nil)); err == nil || err.Error() != "hosts: RetrievePropertiesEx: NoPermission" {
		t.Errorf("without a host there is no reading: %v", err)
	}
	f = singleHost(t)
	f.objects["HostSystem"] = nil
	if _, _, err := f.read(f.target(nil)); err == nil || !strings.Contains(err.Error(), "the account sees none") {
		t.Errorf("no host: %v", err)
	}
}

func TestVMwareLicense(t *testing.T) {
	eval := func(props string) string {
		return `<LicenseManagerLicenseInfo><licenseKey>00000-00000-00000-00000-00000</licenseKey><editionKey>eval</editionKey><name>Evaluation Mode</name>` + props + `</LicenseManagerLicenseInfo>`
	}
	const paid = `<LicenseManagerLicenseInfo><licenseKey>AAAAA</licenseKey><editionKey>esx.standard</editionKey><name>vSphere 8 Standard</name></LicenseManagerLicenseInfo>`
	hours := vmwPair("expirationHours", "long", "480") + vmwPair("expirationMinutes", "int", "28800")
	gone := vmwPair("expirationHours", "long", "0") + vmwPair("expirationMinutes", "int", "0") + vmwPair("expirationDate", "dateTime", "1970-01-01T00:00:00Z")
	for name, c := range map[string]struct {
		licenses, evaluation string
		want                 vmwLicenseFact
	}{
		"evaluation with a date":      {eval(vmwPair("expirationDate", "dateTime", "2026-11-20T08:00:00Z")), hours, vmwLicenseFact{"Evaluation Mode", true, "2026-11-20", false}},
		"evaluation in hours":         {eval(""), hours, vmwLicenseFact{"Evaluation Mode", true, "2026-12-01", false}},
		"evaluation that is over":     {eval(gone), gone, vmwLicenseFact{"Evaluation Mode", true, "", true}},
		"evaluation without a word":   {eval(""), "", vmwLicenseFact{"Evaluation Mode", true, "", false}},
		"a licence beside it":         {eval(gone) + paid, gone, vmwLicenseFact{"vSphere 8 Standard", false, "", false}},
		"a licence before it":         {paid + eval(gone), gone, vmwLicenseFact{"vSphere 8 Standard", false, "", false}},
		"a subscription that is over": {strings.Replace(paid, "</name>", "</name>"+vmwPair("expirationDate", "dateTime", "2026-11-01T00:00:00Z"), 1), gone, vmwLicenseFact{"vSphere 8 Standard", false, "2026-11-01", true}},
	} {
		f := singleHost(t)
		f.objects["LicenseManager"][0].props = map[string]string{"licenses": c.licenses, "evaluation": c.evaluation}
		facts, _ := f.mustRead()
		b, _ := json.Marshal(facts["license"])
		var got vmwLicenseFact
		_ = json.Unmarshal(b, &got)
		if got != c.want {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
}

// What a host answers is data from a stranger: whatever it is, the reader ends with a
// reading or an error, and with nothing left open.
func TestVMwareTakesNoHarm(t *testing.T) {
	envelope := func(method, inside string) string {
		return `<e:Envelope xmlns:e="x" xmlns:xsi="y"><e:Body><` + method + `Response xmlns="urn:vim25">` + inside + `</` + method + `Response></e:Body></e:Envelope>`
	}
	for name, c := range map[string]struct {
		setup func(f *fakeVMware)
		want  string
	}{
		"another web server": {func(f *fakeVMware) { f.doc = "" }, "HTTP 404 from /sdk/vimServiceVersions.xml: is this an ESXi host or a vCenter?"},
		"a page":             {func(f *fakeVMware) { f.doc = "<!DOCTYPE html><html><body><p>Hallo<br></body></html>" }, "version of the API: answer:"},
		"another service": {func(f *fakeVMware) {
			f.doc = "<namespaces><namespace><name>urn:x</name><version>1</version></namespace></namespaces>"
		}, "does not speak the vSphere API"},
		"an old host": {func(f *fakeVMware) {
			f.doc = "<namespaces><namespace><name>urn:vim25</name><version>4.1</version></namespace></namespaces>"
		}, "older than vSphere 5.0"},
		"a strange version": {func(f *fakeVMware) {
			f.doc = `<namespaces><namespace><name>urn:vim25</name><version>9"&#10;X: y</version></namespace></namespaces>`
		}, "older than vSphere 5.0"},
		"neither of the two": {func(f *fakeVMware) { f.about = "<apiType>Workstation</apiType>" }, "neither an ESXi host nor a vCenter"},
		"nothing":            {func(f *fakeVMware) { f.raw[vmwContent] = "" }, "RetrieveServiceContent: answer: EOF"},
		"half an answer":     {func(f *fakeVMware) { f.raw[vmwRetrieve] = envelope("RetrievePropertiesEx", "<returnval>")[:90] }, "what the account may do: RetrievePropertiesEx: answer: XML syntax error"},
		"nested without end": {func(f *fakeVMware) {
			f.raw[vmwRetrieve] = envelope("RetrievePropertiesEx", strings.Repeat("<a>", 100000))
		}, "nested too deep"},
		"a tag without end": {func(f *fakeVMware) {
			f.raw[vmwRetrieve] = envelope("RetrievePropertiesEx", "<a"+strings.Repeat(` a=""`, 600000)+"/>")
		}, "larger than expected"},
		"larger than allowed": {func(f *fakeVMware) {
			f.raw[vmwRetrieve] = envelope("RetrievePropertiesEx", "<a>"+strings.Repeat("x", 5<<20)+"</a>")
		}, "larger than expected"},
		"pages without end": {func(f *fakeVMware) {
			f.raw[vmwRetrieve] = envelope("RetrievePropertiesEx", `<returnval><token>1</token></returnval>`)
			f.raw[vmwContinue] = envelope("ContinueRetrievePropertiesEx", `<returnval><token>1</token></returnval>`)
		}, "does not come to an end"},
		"more than fits in a reading": {func(f *fakeVMware) {
			f.raw[vmwContinue] = envelope("ContinueRetrievePropertiesEx", `<returnval><token>1</token><objects><obj type="Folder">x</obj><y>`+strings.Repeat("x", 3<<20)+`</y></objects></returnval>`)
			for i := range 600 {
				f.add("Datastore", "d"+strconv.Itoa(i), map[string]string{})
			}
		}, "larger than expected"},
		"too many objects": {func(f *fakeVMware) {
			for i := range vmwMaxObjects {
				f.add("Datastore", "d"+strconv.Itoa(i), map[string]string{})
			}
		}, "more than 5000 objects"},
		"a session that is gone": {func(f *fakeVMware) { f.refuse[vmwView] = "NotAuthenticated" }, "what the account may do: CreateContainerView: NotAuthenticated"},
		"no logout":              {func(f *fakeVMware) { f.refuse[vmwLogout] = "NotAuthenticated" }, ""},
	} {
		t.Run(name, func(t *testing.T) {
			f := singleHost(t)
			c.setup(f)
			_, _, err := f.read(f.target(map[string]string{}))
			if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
				t.Fatalf("%v, want %q", err, c.want)
			}
		})
	}

	f := singleHost(t)
	odd := "<a><b>&#x202E;</b></a>-1"
	for _, list := range [][]vmwObj{f.objects["HostSystem"], f.objects["Datastore"], f.objects["VirtualMachine"], f.objects["LicenseManager"]} {
		for _, o := range list {
			for k := range o.props {
				if k != "name" {
					o.props[k] = odd
				}
			}
			if _, ok := o.props["name"]; ok {
				o.props["name"] = "böse\u202e &lt;script&gt; " + strings.Repeat("lang", 100)
			}
			delete(o.props, "effectiveRole")
		}
	}
	facts, _ := f.mustRead()
	b, _ := json.Marshal(facts)
	if strings.Contains(string(b), "\u202e") || strings.Contains(string(b), strings.Repeat("lang", 30)) {
		t.Errorf("not cleaned: %s", b)
	}
	// a word nobody knows is not a state: neither gone nor there
	if h := facts["hosts"].([]any)[0].(map[string]any); h["state"] != "unknown" || !strings.HasPrefix(fmt.Sprint(facts["_unread"]), "[datastores ") || len(facts["datastores"].([]any)) != 0 {
		t.Errorf("made something of nothing: %s", b)
	}
}

// The password goes to the host it is for and to no other.
func TestVMwareFollowsNoRedirect(t *testing.T) {
	f := singleHost(t)
	asked := false
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked = true }))
	defer other.Close()
	front := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
			return
		}
		_, _ = io.WriteString(w, vmwVersionsDoc)
	}))
	defer front.Close()
	target := f.target(map[string]string{})
	target.URL, target.Client = front.URL, front.Client()
	if _, _, err := f.read(target); err == nil || err.Error() != "HTTP 307 from RetrieveServiceContent" || asked {
		t.Errorf("followed %v: %v", asked, err)
	}
}

func TestVMwareLogsOutWhenTimeIsUp(t *testing.T) {
	f := singleHost(t)
	ctx, cancel := context.WithCancel(context.Background())
	target := f.target(map[string]string{})
	client := *target.Client
	rt := client.Transport
	client.Transport = vmwRoundTrip(func(r *http.Request) (*http.Response, error) {
		if f.calls[vmwView] == 1 && r.Context() != context.Background() {
			cancel()
		}
		return rt.RoundTrip(r)
	})
	target.Client = &client
	if _, err := (vmware{}).Read(ctx, target); !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
	if f.open != 0 {
		t.Fatal("the session is left open")
	}
}

type vmwRoundTrip func(*http.Request) (*http.Response, error)

func (f vmwRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestVMwareSmallParts(t *testing.T) {
	if got := vmwEl("a", `x"</a>&<b>`); got != "<a>x&#34;&lt;/a&gt;&amp;&lt;b&gt;</a>" {
		t.Errorf("escaped: %s", got)
	}
	if got := (vmwRef{Type: `T" x="`, ID: "</b>"}).element("obj"); got != `<obj type="T&#34; x=&#34;">&lt;/b&gt;</obj>` {
		t.Errorf("a reference that came from outside: %s", got)
	}
	for name, want := range map[string]bool{"esx1": true, "localhost.localdomain": false, "192.0.2.5": false, "": false} {
		if vmwNamed(name) != want {
			t.Errorf("vmwNamed(%q) = %v", name, !want)
		}
	}
	n, bad := vmwSensors(vmwNode{}, vmwNode{})
	if len(n) != 0 || bad != nil {
		t.Errorf("no sensors: %v %v", n, bad)
	}
}

func TestVMwareFactsFit(t *testing.T) {
	f := newFakeVMware(t, true)
	long := strings.Repeat("sehr-langer-name-", 3)
	for i := range 40 {
		sensors := ""
		for j := range 12 {
			sensors += vmwSensorXML(fmt.Sprintf("%s Sensor %d", long, j), "yellow")
		}
		f.host(fmt.Sprintf("host-%d", i), fmt.Sprintf("%s%02d", long, i), "8.0.3", 100, 100, sensors)
	}
	for i := range 90 {
		f.store(fmt.Sprintf("datastore-%d", i), fmt.Sprintf("%s%02d", long, i), 1000, 1000-i*10, i != 50)
	}
	for i := range 1100 {
		g := f.guest(fmt.Sprintf("vm-%d", i+1), fmt.Sprintf("%s%04d", long, i), "host-1", "192.0.2.10", byte(i))
		if i > 1100-150 {
			g["runtime.powerState"] = "poweredOff"
		}
		if i == 700 {
			g["snapshot.rootSnapshotList"] = vmwSnapXML("VirtualMachineSnapshotTree", pveNow.Add(-90*24*time.Hour), "")
		}
	}
	facts, metrics := f.mustRead()
	if b, _ := json.Marshal(facts); len(b) > pveFactsBudget {
		t.Errorf("%d bytes", len(b))
	}
	if facts["hosts_total"] != 40.0 || facts["datastores_total"] != 90.0 || facts["guests_total"] != 1000.0 || facts["guests_cut"] != true || facts["hosts_cut"] != true || facts["datastores_cut"] != true {
		t.Errorf("the totals stay and a cut list says so: %v", facts["guests_total"])
	}
	if got := fmt.Sprint(facts["_unread"]); got != "[guests]" {
		t.Errorf("only the guests were not read to the end: %s", got)
	}
	if g := facts["guests"].([]any); len(g) == 0 || g[0].(map[string]any)["snapshots"] != 1.0 {
		t.Errorf("the guest with the old snapshot is the last to go: %v", facts["guests"])
	}
	if s := facts["datastores"].([]any)[0].(map[string]any); s["accessible"] != false {
		t.Errorf("the datastore that is away comes first: %v", s)
	}
	if len(metrics) > 256 {
		t.Errorf("%d curves, the server takes 256", len(metrics))
	}
}

// The reader names its parts, the rules look for them under these names.
func TestVMwareReadingIsJudged(t *testing.T) {
	facts, metrics := singleHost(t).mustRead()
	var got []string
	for _, f := range rules.Evaluate(rules.Input{Kind: wire.ConnectorVMware, Facts: facts, Metrics: metrics, Pinned: true, Now: pveNow}) {
		got = append(got, f.Rule+" "+f.Key)
	}
	slices.Sort(got)
	want := []string{"vmw.datastore_full datastore1", "vmw.sensor esx1.muster.example/Fan Block 1 Fan 3", "vmw.sensor esx1.muster.example/Power Supply 2", "vmw.snapshot_old 2"}
	if !slices.Equal(got, want) {
		t.Errorf("findings\n got %v\nwant %v", got, want)
	}
}

// TestVMwareFixture keeps the example the server's tests and the console's preview use.
func TestVMwareFixture(t *testing.T) {
	f := singleHost(t)
	ctx, cancel := context.WithTimeout(context.Background(), readTimeout)
	defer cancel()
	rd, err := vmware{}.Read(ctx, f.target(map[string]string{}))
	if err != nil {
		t.Fatal(err)
	}
	want, err := json.MarshalIndent(map[string]any{"collected_at": pveNow.Format(time.RFC3339), "facts": rd.Facts, "metrics": rd.Metrics}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, '\n')
	path := filepath.Join("..", "..", "..", "fixtures", "connectors", "vmware.json")
	if *update {
		if err := os.WriteFile(path, want, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run `make fixtures`)", err)
	}
	if string(got) != string(want) {
		t.Errorf("%s drifted from the reader (run `make fixtures`)", path)
	}
}

// Two datastores of one name are told apart also while one of them keeps to itself.
func TestVMwareDatastoresOfOneName(t *testing.T) {
	f := singleHost(t)
	f.store("ds-7", "datastore1", 2000, 1500, true)
	names := func() string {
		facts, _ := f.mustRead()
		out := []string{}
		for _, s := range facts["datastores"].([]any) {
			out = append(out, fmt.Sprint(s.(map[string]any)["name"]))
		}
		slices.Sort(out)
		return fmt.Sprint(out, facts["datastores_total"])
	}
	if got := names(); got != "[datastore1 (ds-1) datastore1 (ds-7) nas-iso] 3" {
		t.Fatal(got)
	}
	delete(f.objects["Datastore"][2].props, "summary.accessible")
	if got := names(); got != "[datastore1 (ds-1) nas-iso] 3" {
		t.Errorf("while the other one says nothing: %s", got)
	}
}
