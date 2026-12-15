package apiexporter

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"
	tsclient "tailscale.com/client/tailscale/v2"
)

var fixedNow = time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)

func collector(list Lister) *Collector {
	c := NewCollector(list, slog.New(slog.NewTextHandler(io.Discard, nil)), 0)
	c.now = func() time.Time { return fixedNow }
	return c
}

func at(t time.Time) *tsclient.Time { return &tsclient.Time{Time: t} }

func TestCollectReportsEachDevice(t *testing.T) {
	devices := []tsclient.Device{
		{
			// A connected router with one of its two routes approved.
			NodeID: "n1", Name: "router-a.example.ts.net", Hostname: "router-a", ConnectedToControl: true,
			AdvertisedRoutes: []string{"10.0.0.0/16", "10.1.0.0/16"}, EnabledRoutes: []string{"10.0.0.0/16"},
		},
		{
			// Off the control plane, but seen two minutes ago: still online.
			NodeID: "n2", Name: "router-b.example.ts.net", Hostname: "router-b",
			LastSeen: at(fixedNow.Add(-2 * time.Minute)), AdvertisedRoutes: []string{"10.2.0.0/16"}, EnabledRoutes: []string{"10.2.0.0/16"},
		},
		{
			// Seen an hour ago: offline. An enabled route it no longer
			// advertises is not counted.
			NodeID: "n3", Name: "router-c.example.ts.net", Hostname: "router-c",
			LastSeen: at(fixedNow.Add(-time.Hour)), AdvertisedRoutes: []string{"10.3.0.0/16"}, EnabledRoutes: []string{"10.3.0.0/16", "10.9.0.0/16"},
		},
		{
			// Never seen, no node id: the legacy id names it, and it has no
			// last-seen series.
			ID: "4", Name: "laptop.example.ts.net", Hostname: "laptop",
		},
		{
			// A repeat of n1 is dropped rather than failing the scrape.
			NodeID: "n1", Name: "router-a.example.ts.net", Hostname: "router-a", ConnectedToControl: true,
		},
	}
	c := collector(func(context.Context) ([]tsclient.Device, error) { return devices, nil })

	want := `
# HELP tailscale_api_exporter_devices The number of devices this scrape reported.
# TYPE tailscale_api_exporter_devices gauge
tailscale_api_exporter_devices 4
# HELP tailscale_api_exporter_up 1 when this scrape's call to the Tailscale API succeeded, else 0.
# TYPE tailscale_api_exporter_up gauge
tailscale_api_exporter_up 1
# HELP tailscale_devices_last_seen_timestamp When the control plane last saw the device, in seconds since the epoch; the scrape time while it is connected.
# TYPE tailscale_devices_last_seen_timestamp gauge
tailscale_devices_last_seen_timestamp{hostname="router-a",id="n1",name="router-a.example.ts.net"} 1.893553445e+09
tailscale_devices_last_seen_timestamp{hostname="router-b",id="n2",name="router-b.example.ts.net"} 1.893553325e+09
tailscale_devices_last_seen_timestamp{hostname="router-c",id="n3",name="router-c.example.ts.net"} 1.893549845e+09
# HELP tailscale_devices_online 1 when the device is connected to the control plane or was seen within the online window, else 0.
# TYPE tailscale_devices_online gauge
tailscale_devices_online{hostname="laptop",id="4",name="laptop.example.ts.net"} 0
tailscale_devices_online{hostname="router-a",id="n1",name="router-a.example.ts.net"} 1
tailscale_devices_online{hostname="router-b",id="n2",name="router-b.example.ts.net"} 1
tailscale_devices_online{hostname="router-c",id="n3",name="router-c.example.ts.net"} 0
# HELP tailscale_devices_routes_advertised The number of subnet routes the device advertises.
# TYPE tailscale_devices_routes_advertised gauge
tailscale_devices_routes_advertised{hostname="laptop",id="4",name="laptop.example.ts.net"} 0
tailscale_devices_routes_advertised{hostname="router-a",id="n1",name="router-a.example.ts.net"} 2
tailscale_devices_routes_advertised{hostname="router-b",id="n2",name="router-b.example.ts.net"} 1
tailscale_devices_routes_advertised{hostname="router-c",id="n3",name="router-c.example.ts.net"} 1
# HELP tailscale_devices_routes_enabled The number of the device's advertised routes that are enabled (approved).
# TYPE tailscale_devices_routes_enabled gauge
tailscale_devices_routes_enabled{hostname="laptop",id="4",name="laptop.example.ts.net"} 0
tailscale_devices_routes_enabled{hostname="router-a",id="n1",name="router-a.example.ts.net"} 1
tailscale_devices_routes_enabled{hostname="router-b",id="n2",name="router-b.example.ts.net"} 1
tailscale_devices_routes_enabled{hostname="router-c",id="n3",name="router-c.example.ts.net"} 1
`
	require.NoError(t, testutil.CollectAndCompare(c, strings.NewReader(want),
		"tailscale_api_exporter_devices", "tailscale_api_exporter_up",
		"tailscale_devices_last_seen_timestamp", "tailscale_devices_online",
		"tailscale_devices_routes_advertised", "tailscale_devices_routes_enabled"))
}

func TestCollectReportsNoDeviceWhenTheAPIFails(t *testing.T) {
	c := collector(func(context.Context) ([]tsclient.Device, error) { return nil, errors.New("403 forbidden") })

	want := `
# HELP tailscale_api_exporter_up 1 when this scrape's call to the Tailscale API succeeded, else 0.
# TYPE tailscale_api_exporter_up gauge
tailscale_api_exporter_up 0
`
	require.NoError(t, testutil.CollectAndCompare(c, strings.NewReader(want), "tailscale_api_exporter_up", "tailscale_devices_online"))
	require.Equal(t, 2, testutil.CollectAndCount(c), "only up and the duration")
}

func TestCollectReportsAuthorizationAndKeyExpiry(t *testing.T) {
	expiry := time.Date(2030, 1, 3, 3, 4, 5, 0, time.UTC)
	devices := []tsclient.Device{
		{
			// Authorized, key expires: both series.
			NodeID: "n1", Name: "router-a.example.ts.net", Hostname: "router-a",
			Authorized: true, Expires: tsclient.Time{Time: expiry},
		},
		{
			// Waiting for approval: 0, and its key still has a date.
			NodeID: "n2", Name: "router-b.example.ts.net", Hostname: "router-b",
			Authorized: false, Expires: tsclient.Time{Time: expiry.Add(time.Hour)},
		},
		{
			// Key expiry disabled: the API still returns a date, which is not reported.
			NodeID: "n3", Name: "router-c.example.ts.net", Hostname: "router-c",
			Authorized: true, KeyExpiryDisabled: true, Expires: tsclient.Time{Time: expiry},
		},
		{
			// No expiry known: no key expiry series.
			NodeID: "n4", Name: "router-d.example.ts.net", Hostname: "router-d",
			Authorized: true,
		},
	}
	c := collector(func(context.Context) ([]tsclient.Device, error) { return devices, nil })

	want := `
# HELP tailscale_devices_authorized 1 when the device is authorized on the tailnet, 0 when it waits for an admin's approval.
# TYPE tailscale_devices_authorized gauge
tailscale_devices_authorized{hostname="router-a",id="n1",name="router-a.example.ts.net"} 1
tailscale_devices_authorized{hostname="router-b",id="n2",name="router-b.example.ts.net"} 0
tailscale_devices_authorized{hostname="router-c",id="n3",name="router-c.example.ts.net"} 1
tailscale_devices_authorized{hostname="router-d",id="n4",name="router-d.example.ts.net"} 1
# HELP tailscale_devices_key_expiry_timestamp When the device's node key expires, in seconds since the epoch; absent when expiry is disabled or unknown.
# TYPE tailscale_devices_key_expiry_timestamp gauge
tailscale_devices_key_expiry_timestamp{hostname="router-a",id="n1",name="router-a.example.ts.net"} 1.893639845e+09
tailscale_devices_key_expiry_timestamp{hostname="router-b",id="n2",name="router-b.example.ts.net"} 1.893643445e+09
`
	require.NoError(t, testutil.CollectAndCompare(c, strings.NewReader(want),
		"tailscale_devices_authorized", "tailscale_devices_key_expiry_timestamp"))
}

func TestDescribeIncludesEveryMetric(t *testing.T) {
	ch := make(chan *prometheus.Desc, 16)
	collector(nil).Describe(ch)
	close(ch)
	var got []string
	for d := range ch {
		got = append(got, d.String())
	}
	for _, name := range []string{
		"tailscale_devices_authorized", "tailscale_devices_key_expiry_timestamp",
		"tailscale_devices_online", "tailscale_devices_last_seen_timestamp",
	} {
		require.Contains(t, strings.Join(got, "\n"), `"`+name+`"`)
	}
	require.Len(t, got, 9)
}

func TestScopesAreTheTwoDeviceReadScopes(t *testing.T) {
	require.Equal(t, []string{"devices:core:read", "devices:routes:read"}, Scopes)
}
