package console

import (
	"io/fs"
	"net/http"

	"github.com/viico-labs/excubra/internal/server/store"
)

// Who may do what (ADR-0033). Every route of the console stands in the table below with
// what it asks for, and nothing is served that does not stand there. The rule behind it:
// a technician works with what is there; what is set up once, gives access, sends data
// out or cannot be taken back is an admin's.

// access is what a route asks of whoever calls it.
type access int

const (
	undeclared access = iota // nobody said: counts as admin, and a test fails
	open                     // no session: the way in, and the files it needs
	techniker                // any account
	admin
)

// allows reports whether an account with this role gets through.
func (a access) allows(role string) bool {
	switch role {
	case store.UserAdmin:
		return true
	case store.UserTechniker:
		return a == techniker || a == open
	}
	return a == open
}

type route struct {
	pattern string
	need    access
	handler http.HandlerFunc
}

func (s *Server) routes() []route {
	static, _ := fs.Sub(staticFS, "static")
	return []route{
		// The way in.
		{"GET /static/", open, http.StripPrefix("/static/", http.FileServer(http.FS(static))).ServeHTTP},
		{"GET /ca.crt", open, s.caCert},
		{"GET /login", open, s.loginPage},
		{"POST /login", open, s.loginSubmit},
		{"GET /login/code", open, s.loginCodePage},
		{"POST /login/code", open, s.loginCodeSubmit},
		{"GET /setup", open, s.setupPage},
		{"GET /setup/{code}", open, s.setupPage},
		{"POST /setup", open, s.setupSubmit},
		{"GET /setup/password", open, s.setupPasswordPage},
		{"POST /setup/password", open, s.setupPasswordSubmit},
		{"GET /setup/code", open, s.setupCodePage},
		{"POST /setup/code", open, s.setupCodeSubmit},

		// Everybody's own account.
		{"POST /logout", techniker, s.logout},
		{"POST /api/logout", techniker, s.logout},
		{"GET /api/account", techniker, s.apiAccount},
		{"POST /api/account/sessions/end", techniker, s.otherSessionsEnd},
		{"GET /account/password", techniker, s.passwordPage},
		{"POST /account/password", techniker, s.passwordSubmit},

		// What everybody sees.
		{"GET /api/me", techniker, s.apiMe},
		{"GET /api/overview", techniker, s.apiOverview},
		{"GET /api/search", techniker, s.apiSearch},
		{"GET /api/sites", techniker, s.apiSites},
		{"GET /api/tenants", techniker, s.apiTenants},
		{"GET /api/tenants/{id}", techniker, s.apiTenant},
		{"GET /api/tenants/{id}/report", techniker, s.apiTenantReport},
		{"GET /api/tenants/{id}/report.md", techniker, s.tenantReportMarkdown},
		{"GET /api/tenants/{id}/report.pdf", techniker, s.tenantReportPDF},
		{"GET /api/tenants/{id}/prevention", techniker, s.apiPrevention},
		{"GET /api/tenants/{id}/prevention.pdf", techniker, s.preventionPDF},
		{"GET /api/sites/{id}", techniker, s.apiSite},
		{"GET /api/devices/{id}", techniker, s.apiDevice},
		{"GET /api/hosts/{id}", techniker, s.apiHost},
		{"GET /api/events", techniker, s.apiEvents},
		{"GET /api/boxes", techniker, s.apiBoxes},
		{"GET /api/boxes/{id}", techniker, s.apiBox},
		{"GET /api/sites/{id}/remote", techniker, s.apiSiteRemote},
		{"GET /api/findings", techniker, s.apiFindings},
		{"GET /api/devices/{id}/findings", techniker, s.apiDeviceFindings},
		{"GET /api/devices/{id}/logs", techniker, s.apiDeviceLogs},
		{"GET /api/sites/{id}/ai", techniker, s.apiSiteAI},
		{"GET /api/sites/{id}/scan", techniker, s.apiSiteScan},
		{"GET /api/sites/{id}/dns", techniker, s.apiSiteDNS},
		{"GET /api/sites/{id}/syslog", techniker, s.apiSiteSyslog},
		{"GET /api/sites/{id}/syslog/lines", techniker, s.apiSyslogLines},
		{"GET /api/sites/{id}/syslog/bars", techniker, s.apiSyslogBars},
		{"GET /api/sites/{id}/syslog/lines.txt", techniker, s.syslogText},
		{"GET /api/outpost", techniker, s.apiOutpost},
		{"GET /api/map/tiles/{z}/{x}/{y}", techniker, s.mapTile},
		{"GET /api/patches/machines", techniker, s.apiPatchMachines},
		{"GET /api/devices/{id}/patch", techniker, s.apiDevicePatch},
		{"GET /api/sites/{id}/watch/suggestion", techniker, s.apiSiteWatchSuggestion},
		{"GET /api/devices/{id}/connectors", techniker, s.apiDeviceConnectors},
		{"GET /api/connectors/{id}/samples", techniker, s.apiConnectorSamples},
		{"GET /api/updates", techniker, s.apiUpdates},
		{"GET /api/maintenance", techniker, s.apiMaintenance},
		{"GET /api/audit", techniker, s.apiAudit},
		// Everything that is not an endpoint is the app: it routes client-side. A link from
		// before the merge (/app/…) still lands in the right place.
		{"GET /app/{path...}", techniker, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/"+r.PathValue("path"), http.StatusMovedPermanently)
		}},
		{"GET /", techniker, s.spa},

		// The daily work.
		{"POST /api/devices/{id}/watch", techniker, s.deviceWatch},
		{"POST /api/devices/{id}/monitor", techniker, s.deviceMonitor},
		{"POST /api/devices/{id}/ignore", techniker, s.deviceIgnore},
		{"POST /api/devices/{id}/scan-skip", techniker, s.deviceScanSkip},
		{"POST /api/hosts/{id}", techniker, s.hostUpdate},
		{"POST /api/hosts/{id}/unwatch", techniker, s.hostUnwatch},
		{"POST /api/hosts/{id}/uplink", techniker, s.hostUplink},
		{"POST /api/hosts/{id}/delete", techniker, s.hostDelete},
		{"POST /api/hosts/{id}/maintenance", techniker, s.hostMaintenance},
		{"POST /api/hosts/{id}/hours", techniker, s.hostHours},
		{"POST /api/sites/{id}/ai/assess", techniker, s.siteAIAssess},
		{"POST /api/sites/{id}/cut", techniker, s.siteCut},
		{"POST /api/sites/{id}/geocode", techniker, s.siteGeocode},
		{"POST /api/sites/{id}/location", techniker, s.siteLocationSet},
		{"POST /api/pins", techniker, s.pinToggle},
		{"POST /api/patches/assign", techniker, s.patchesAssign},
		{"POST /api/sites/{id}/watch/suggested", techniker, s.siteWatchSuggested},
		{"POST /api/boxes/{id}/tasks", techniker, s.boxTask},
		{"POST /api/boxes/{id}/pin", techniker, s.boxPIN},
		{"POST /api/sites/{id}/tasks", techniker, s.siteTask},
		{"POST /api/ack", techniker, s.ackSet},
		{"POST /api/ack/delete", techniker, s.ackDelete},
		{"POST /api/maintenance", techniker, s.maintenanceCreate},
		{"POST /api/maintenance/{id}/end", techniker, s.maintenanceEnd},

		// What is set up once, gives access, sends data out or cannot be taken back.
		{"POST /api/tenants", admin, s.tenantCreate},
		{"POST /api/tenants/{id}/sites", admin, s.siteCreate},
		{"POST /api/boxes/{id}/assign", admin, s.boxAssign},
		{"POST /api/boxes/{id}/settings", admin, s.boxSettings},
		{"POST /api/boxes/{id}/netbird", admin, s.boxNetbird},
		{"POST /api/boxes/{id}/revoke", admin, s.boxRevoke},
		{"POST /api/boxes/{id}/delete", admin, s.boxDelete},
		{"POST /api/sites/{id}/remote/enable", admin, s.remoteEnable},
		{"POST /api/sites/{id}/remote/disable", admin, s.remoteDisable},
		{"POST /api/sites/{id}/remote/remove", admin, s.remoteRemove},
		{"POST /api/sites/{id}/remote/nets", admin, s.remoteNetAdd},
		{"POST /api/sites/{id}/remote/nets/remove", admin, s.remoteNetRemove},
		{"GET /api/settings/netbird", admin, s.apiRemoteSettings},
		{"POST /api/settings/netbird", admin, s.remoteSettingsSave},
		{"POST /api/settings/netbird/test", admin, s.remoteSettingsTest},
		{"GET /api/settings/ai", admin, s.apiAISettings},
		{"POST /api/settings/ai", admin, s.aiSettingsSave},
		{"POST /api/settings/ai/test", admin, s.aiSettingsTest},
		{"POST /api/settings/ai/limits", admin, s.aiLimitsSave},
		{"POST /api/settings/ai/local", admin, s.aiHouseSave},
		{"POST /api/settings/ai/local/test", admin, s.aiHouseTest},
		{"GET /api/settings/operator", admin, s.apiOperatorSettings},
		{"POST /api/settings/operator", admin, s.operatorSettingsSave},
		{"GET /api/settings/outside", admin, s.apiOutsideSettings},
		{"POST /api/settings/outside", admin, s.outsideSettingsSave},
		{"GET /api/settings/alarm", admin, s.apiAlarmSettings},
		{"POST /api/settings/alarm", admin, s.withAlarm(s.alarmSettingsSave)},
		{"POST /api/settings/alarm/mail", admin, s.withAlarm(s.alarmMailSave)},
		{"POST /api/settings/alarm/life", admin, s.withAlarm(s.alarmLifeSave)},
		{"POST /api/alarm/recipients", admin, s.withAlarm(s.alarmRecipientSave)},
		{"POST /api/alarm/recipients/{id}", admin, s.withAlarm(s.alarmRecipientSave)},
		{"POST /api/alarm/recipients/{id}/switch", admin, s.withAlarm(s.alarmRecipientSwitch)},
		{"POST /api/alarm/recipients/{id}/delete", admin, s.withAlarm(s.alarmRecipientDelete)},
		{"POST /api/alarm/recipients/{id}/test", admin, s.withAlarm(s.alarmRecipientTest)},
		{"GET /api/settings/vuln", admin, s.apiVulnSettings},
		{"POST /api/settings/vuln", admin, s.vulnSettingsSave},
		{"POST /api/tenants/{id}/ai", admin, s.tenantAISet},
		{"GET /api/settings/packages", admin, s.apiPackages},
		{"POST /api/settings/packages", admin, s.packageSave},
		{"POST /api/settings/packages/{id}", admin, s.packageSave},
		{"POST /api/settings/packages/{id}/delete", admin, s.packageDelete},
		{"POST /api/tenants/{id}/package", admin, s.tenantPackageSet},
		{"GET /api/settings/portal", admin, s.apiPortal},
		{"POST /api/settings/portal", admin, s.withPortal(s.portalSave)},
		{"POST /api/settings/portal/disconnect", admin, s.withPortal(s.portalDisconnect)},
		{"POST /api/settings/portal/again", admin, s.withPortal(s.portalAgain)},
		{"GET /api/tenants/{id}/portal", admin, s.apiTenantPortal},
		{"POST /api/tenants/{id}/portal", admin, s.withPortal(s.tenantPortalSet)},
		{"POST /api/tenants/{id}/portal/accounts", admin, s.withPortal(s.portalInvite)},
		{"POST /api/tenants/{id}/portal/accounts/{account}/again", admin, s.withPortal(s.portalInviteAgain)},
		{"POST /api/tenants/{id}/portal/accounts/{account}/delete", admin, s.withPortal(s.portalWithdraw)},
		{"GET /api/tenants/{id}/report/mail", admin, s.apiReportMail},
		{"POST /api/tenants/{id}/report/mail", admin, s.withReports(s.reportMailAdd)},
		{"POST /api/tenants/{id}/report/mail/{recipient}/send", admin, s.withReports(s.reportMailSend)},
		{"POST /api/tenants/{id}/report/mail/{recipient}/delete", admin, s.withReports(s.reportMailRemove)},
		{"POST /api/tenants/{id}/ai/live", admin, s.tenantAILiveSet},
		{"POST /api/sites/{id}/scan", admin, s.siteScanSet},
		{"POST /api/sites/{id}/outside", admin, s.siteOutsideSet},
		{"POST /api/sites/{id}/canary", admin, s.siteCanarySet},
		{"POST /api/sites/{id}/newdevice", admin, s.siteNewDeviceSet},
		{"POST /api/sites/{id}/dns", admin, s.siteDNSSet},
		{"POST /api/sites/{id}/syslog", admin, s.siteSyslogSet},
		{"POST /api/tenants/{id}/syslog", admin, s.tenantSyslogSet},
		{"GET /api/patches", admin, s.apiPatches},
		{"POST /api/patches/credentials", admin, s.patchesCredentials},
		{"POST /api/patches/link", admin, s.patchesLink},
		{"GET /api/settings/dns", admin, s.apiDNSSettings},
		{"POST /api/settings/dns", admin, s.dnsSettingsSave},
		{"POST /api/devices/{id}/connectors", admin, s.connectorCreate},
		{"POST /api/connectors/{id}/secret", admin, s.connectorSecret},
		{"POST /api/connectors/{id}/pin", admin, s.connectorPin},
		{"POST /api/connectors/{id}/toggle", admin, s.connectorToggle},
		{"POST /api/connectors/{id}/delete", admin, s.connectorDelete},
		{"POST /api/boxes/{id}/channel", admin, s.boxChannel},
		{"POST /api/updates/channel", admin, s.updatesChannel},
		{"POST /api/updates/rollout", admin, s.updatesRollout},
		{"POST /api/updates/catalog", admin, s.updatesCatalog},
		{"POST /api/updates/server", admin, s.updatesServer},
		{"POST /api/updates/server-channel", admin, s.updatesServerChannel},
		{"GET /api/webhooks", admin, s.apiWebhooks},
		{"POST /api/webhooks", admin, s.webhookCreate},
		{"POST /api/webhooks/{id}", admin, s.webhookUpdate},
		{"POST /api/webhooks/{id}/delete", admin, s.webhookDelete},
		{"POST /api/webhooks/{id}/test", admin, s.webhookTest},
		{"GET /api/keys", admin, s.apiKeys},
		{"POST /api/keys", admin, s.apiKeysCreate},
		{"POST /api/keys/{id}/revoke", admin, s.keyRevoke},
		{"GET /api/tokens", admin, s.apiTokens},
		{"POST /api/tokens", admin, s.tokenCreate},
		{"POST /api/tokens/{id}/revoke", admin, s.tokenRevoke},
		{"POST /api/sources", admin, s.sourceCreate},
		{"GET /api/users", admin, s.apiUsers},
		{"POST /api/users", admin, s.userCreate},
		{"POST /api/users/{id}", admin, s.userRename},
		{"POST /api/users/{id}/role", admin, s.userRole},
		{"POST /api/users/{id}/disable", admin, s.userDisable},
		{"POST /api/users/{id}/enable", admin, s.userEnable},
		{"POST /api/users/{id}/reset", admin, s.userReset},
		{"POST /api/users/{id}/delete", admin, s.userDelete},
	}
}

// Handler returns the console: the routes of the table and nothing else.
func (s *Server) Handler() http.Handler { return s.headers(s.mount(s.routes())) }

func (s *Server) mount(rs []route) *http.ServeMux {
	mux := http.NewServeMux()
	// Where there is no session there is no token to check: a form from another site is
	// told by its origin.
	sameSite := http.NewCrossOriginProtection()
	for _, r := range rs {
		if r.need == open {
			mux.Handle(r.pattern, sameSite.Handler(r.handler))
			continue
		}
		mux.Handle(r.pattern, s.auth(r.need, r.handler))
	}
	return mux
}
