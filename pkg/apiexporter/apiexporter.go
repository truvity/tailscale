// Package apiexporter exposes a tailnet's device state, as the Tailscale API
// reports it, as Prometheus metrics: whether each device is online, how many
// routes it advertises and how many of them are enabled, when the control
// plane last saw it, whether it is authorized on the tailnet (or waits for an
// admin's approval), and when its node key expires.
//
// It reads one endpoint, the device list with all fields, so the OAuth client
// it runs as needs two read scopes and nothing else: devices:core:read and
// devices:routes:read ([Scopes]). Nothing is cached: every scrape is one API
// call, so a scrape interval of a minute or more keeps well inside the API's
// rate limits.
//
// A scrape whose API call fails reports no device at all, and
// tailscale_api_exporter_up 0. An alert on the absence of the device series is
// how a consumer learns that the device alerts cannot fire.
package apiexporter

import (
	"context"
	"log/slog"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	tsclient "tailscale.com/client/tailscale/v2"
)

// Scopes are the OAuth scopes the exporter asks for, and the only ones its
// client needs.
var Scopes = []string{"devices:core:read", "devices:routes:read"}

// OnlineWindow is how recently the control plane must have seen a device that
// is not connected to it for the device to count as online.
const OnlineWindow = 5 * time.Minute

// DefaultTimeout bounds one scrape's API call.
const DefaultTimeout = 30 * time.Second

// Lister lists a tailnet's devices with every field, routes included.
// [NewLister] adapts the Tailscale client to it; a test passes its own.
type Lister func(ctx context.Context) ([]tsclient.Device, error)

// NewLister lists the devices of the tailnet the client is bound to.
func NewLister(c *tsclient.Client) Lister {
	return func(ctx context.Context) ([]tsclient.Device, error) {
		return c.Devices().List(ctx, tsclient.WithFields(tsclient.IncludeFieldsAll))
	}
}

var deviceLabels = []string{"id", "name", "hostname"}

var (
	onlineDesc = prometheus.NewDesc("tailscale_devices_online",
		"1 when the device is connected to the control plane or was seen within the online window, else 0.", deviceLabels, nil)
	advertisedDesc = prometheus.NewDesc("tailscale_devices_routes_advertised",
		"The number of subnet routes the device advertises.", deviceLabels, nil)
	enabledDesc = prometheus.NewDesc("tailscale_devices_routes_enabled",
		"The number of the device's advertised routes that are enabled (approved).", deviceLabels, nil)
	lastSeenDesc = prometheus.NewDesc("tailscale_devices_last_seen_timestamp",
		"When the control plane last saw the device, in seconds since the epoch; the scrape time while it is connected.", deviceLabels, nil)
	authorizedDesc = prometheus.NewDesc("tailscale_devices_authorized",
		"1 when the device is authorized on the tailnet, 0 when it waits for an admin's approval.", deviceLabels, nil)
	keyExpiryDesc = prometheus.NewDesc("tailscale_devices_key_expiry_timestamp",
		"When the device's node key expires, in seconds since the epoch; absent when expiry is disabled or unknown.", deviceLabels, nil)
	upDesc = prometheus.NewDesc("tailscale_api_exporter_up",
		"1 when this scrape's call to the Tailscale API succeeded, else 0.", nil, nil)
	durationDesc = prometheus.NewDesc("tailscale_api_exporter_scrape_duration_seconds",
		"How long this scrape's call to the Tailscale API took.", nil, nil)
	devicesDesc = prometheus.NewDesc("tailscale_api_exporter_devices",
		"The number of devices this scrape reported.", nil, nil)
)

// Collector is a prometheus.Collector over one tailnet's device list.
type Collector struct {
	list    Lister
	log     *slog.Logger
	timeout time.Duration
	now     func() time.Time
}

// NewCollector collects through list. A zero timeout means [DefaultTimeout].
func NewCollector(list Lister, log *slog.Logger, timeout time.Duration) *Collector {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	return &Collector{list: list, log: log, timeout: timeout, now: time.Now}
}

// Describe implements prometheus.Collector.
func (c *Collector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{onlineDesc, advertisedDesc, enabledDesc, lastSeenDesc, authorizedDesc, keyExpiryDesc, upDesc, durationDesc, devicesDesc} {
		ch <- d
	}
}

// Collect implements prometheus.Collector: one API call, then one series of
// each device metric for every device.
func (c *Collector) Collect(ch chan<- prometheus.Metric) {
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
	defer cancel()

	start := c.now()
	devices, err := c.list(ctx)
	now := c.now()
	ch <- prometheus.MustNewConstMetric(durationDesc, prometheus.GaugeValue, now.Sub(start).Seconds())
	if err != nil {
		// The error is the client's; it carries neither the token nor the
		// client secret.
		c.log.Error("listing the tailnet's devices failed", slog.Any("error", err))
		ch <- prometheus.MustNewConstMetric(upDesc, prometheus.GaugeValue, 0)
		return
	}
	ch <- prometheus.MustNewConstMetric(upDesc, prometheus.GaugeValue, 1)

	seen := make(map[string]bool, len(devices))
	reported := 0
	for i := range devices {
		d := &devices[i]
		id := d.NodeID
		if id == "" {
			id = d.ID
		}
		if id == "" || seen[id] {
			// Two series with one label set would fail the whole scrape.
			continue
		}
		seen[id] = true
		reported++
		labels := []string{id, d.Name, d.Hostname}

		lastSeen, known := lastSeenAt(d, now)
		ch <- prometheus.MustNewConstMetric(onlineDesc, prometheus.GaugeValue, boolValue(online(d, lastSeen, known, now)), labels...)
		ch <- prometheus.MustNewConstMetric(advertisedDesc, prometheus.GaugeValue, float64(len(d.AdvertisedRoutes)), labels...)
		ch <- prometheus.MustNewConstMetric(enabledDesc, prometheus.GaugeValue, float64(enabledOf(d)), labels...)
		if known {
			ch <- prometheus.MustNewConstMetric(lastSeenDesc, prometheus.GaugeValue, float64(lastSeen.Unix()), labels...)
		}
		ch <- prometheus.MustNewConstMetric(authorizedDesc, prometheus.GaugeValue, boolValue(d.Authorized), labels...)
		if expiry, ok := keyExpiryAt(d); ok {
			ch <- prometheus.MustNewConstMetric(keyExpiryDesc, prometheus.GaugeValue, float64(expiry.Unix()), labels...)
		}
	}
	ch <- prometheus.MustNewConstMetric(devicesDesc, prometheus.GaugeValue, float64(reported))
}

// lastSeenAt is when the control plane last saw d: now while d is connected,
// else its lastSeen, which the API leaves empty for a connected device.
func lastSeenAt(d *tsclient.Device, now time.Time) (time.Time, bool) {
	if d.ConnectedToControl {
		return now, true
	}
	if d.LastSeen == nil || d.LastSeen.IsZero() {
		return time.Time{}, false
	}
	return d.LastSeen.Time, true
}

// keyExpiryAt is when d's node key expires. It is not known while key expiry
// is disabled for d, and the API leaves expires empty when it has no date.
func keyExpiryAt(d *tsclient.Device) (time.Time, bool) {
	if d.KeyExpiryDisabled || d.Expires.IsZero() {
		return time.Time{}, false
	}
	return d.Expires.Time, true
}

func online(d *tsclient.Device, lastSeen time.Time, known bool, now time.Time) bool {
	if d.ConnectedToControl {
		return true
	}
	return known && now.Sub(lastSeen) <= OnlineWindow
}

// enabledOf counts the advertised routes that are enabled. The API can list an
// enabled route the device no longer advertises; that one is not counted, so
// enabled never exceeds advertised.
func enabledOf(d *tsclient.Device) int {
	advertised := make(map[string]bool, len(d.AdvertisedRoutes))
	for _, r := range d.AdvertisedRoutes {
		advertised[r] = true
	}
	n := 0
	for _, r := range d.EnabledRoutes {
		if advertised[r] {
			n++
			advertised[r] = false
		}
	}
	return n
}

func boolValue(b bool) float64 {
	if b {
		return 1
	}
	return 0
}
