package console_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
)

// What a customer booked is chosen on their page and shows what of it runs; a package
// somebody has cannot be deleted under them.
func TestPackagesInTheConsole(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	post := func(path string, form url.Values, want int) {
		t.Helper()
		if status, body, _ := f.post(path, form, true); status != want {
			t.Fatalf("%s: %d %s", path, status, body)
		}
	}
	post("/api/tenants", url.Values{"slug": {"p"}, "name": {"Muster GmbH"}}, http.StatusOK)
	post("/api/settings/packages", url.Values{"name": {"Basis"}, "functions": {"watch,report"}, "extras": {"Ein Termin im Jahr\n"}}, http.StatusOK)
	post("/api/settings/packages", url.Values{"name": {"basis"}, "functions": {"watch"}}, http.StatusBadRequest)

	var list struct {
		Packages []struct {
			ID        string
			Customers int
		}
		Functions []struct{ ID, Label string }
	}
	read := func() {
		t.Helper()
		_, body := f.get("/api/settings/packages")
		if err := json.Unmarshal([]byte(body), &list); err != nil {
			t.Fatal(err)
		}
	}
	read()
	if len(list.Packages) != 1 || len(list.Functions) == 0 || list.Functions[0].Label == "" {
		t.Fatalf("list: %+v", list)
	}
	pkg := list.Packages[0].ID
	post("/api/tenants/ten_p/package", url.Values{"package": {"pkg_gone"}}, http.StatusBadRequest)
	post("/api/tenants/ten_p/package", url.Values{"package": {pkg}}, http.StatusOK)
	var ten struct {
		Booked *struct {
			Name      string
			Functions []struct{ ID, State string }
			Extras    []string
		}
		Packages []struct{ ID, Name string }
	}
	_, body := f.get("/api/tenants/ten_p")
	if err := json.Unmarshal([]byte(body), &ten); err != nil {
		t.Fatal(err)
	}
	if ten.Booked == nil || ten.Booked.Name != "Basis" || len(ten.Booked.Functions) != 2 || ten.Booked.Functions[0].State != "off" || len(ten.Booked.Extras) != 1 || len(ten.Packages) != 1 {
		t.Fatalf("customer: %s", body)
	}
	if read(); list.Packages[0].Customers != 1 {
		t.Errorf("customers: %+v", list.Packages)
	}
	post("/api/settings/packages/"+pkg+"/delete", url.Values{}, http.StatusBadRequest)
	post("/api/tenants/ten_p/package", url.Values{"package": {""}}, http.StatusOK)
	post("/api/settings/packages/"+pkg+"/delete", url.Values{}, http.StatusOK)
}
