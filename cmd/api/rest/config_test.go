// SPDX-License-Identifier: Apache-2.0
// Copyright 2023-2026 Edgecom LLC

package rest

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/edgecomllc/eupf/cmd/config"
	"github.com/edgecomllc/eupf/cmd/core"
	"github.com/gin-gonic/gin"
)

// A rejected request must change neither the running nor the saved configuration.
func TestRejectedConfigIsNotApplied(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, c := range []struct{ path, body string }{
		{"/config/pfcp_timers", `{"association_setup_timeout":7}`},
		{"/config/pfcp_timers", `{"heartbeat_timeout":7}`},
		{"/config/pfcp_timers", `{"association_setup_timeout":7,"heartbeat_timeout":0}`},
		{"/config/pfcp_timers", `not json`},
		{"/config/gtp_path", `{"gtp_echo_interval":7}`},
		{"/config/gtp_path", `{"gtp_peer":["192.0.2.2:2152"]}`},
		{"/config/gtp_path", `not json`},
	} {
		t.Run(c.path+" "+c.body, func(t *testing.T) {
			t.Chdir(t.TempDir()) // the configuration is saved to ./config.yml
			cfg := config.UpfConfig{
				AssociationSetupTimeout: 5,
				HeartbeatTimeout:        5,
				GtpPeer:                 []string{"192.0.2.1:2152"},
				GtpEchoInterval:         10,
			}
			before := cfg
			h := &ApiHandler{
				Cfg:            &cfg,
				pfcpSrv:        map[string]*core.PfcpConnection{core.N4PFCPKeyName: {}},
				GtpPathManager: core.NewGtpPathManager("127.0.0.1:0", 10*time.Second),
			}
			router := gin.New()
			h.initDefaultRoutes(router.Group(""))
			w := httptest.NewRecorder()
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Errorf("panic: %v", r)
					}
				}()
				router.ServeHTTP(w, httptest.NewRequest(http.MethodPost, c.path, strings.NewReader(c.body)))
			}()

			if w.Code != http.StatusBadRequest {
				t.Errorf("status %d, want 400", w.Code)
			}
			var response map[string]string
			if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || response["error"] == "" {
				t.Errorf("response %q, want one JSON object with an error", w.Body)
			}
			if !reflect.DeepEqual(cfg, before) {
				t.Errorf("configuration changed: %+v", cfg)
			}
			if _, err := os.Stat("config.yml"); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("configuration saved (%v)", err)
			}
		})
	}
}
