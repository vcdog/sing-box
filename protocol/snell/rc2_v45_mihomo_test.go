//go:build xboard_snell_preview

package snell

import (
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

func TestRC2V45MihomoTCP(t *testing.T) {
	binary := os.Getenv("XB_MIHOMO_BINARY")
	if binary == "" {
		t.Skip("requires verified external Mihomo binary")
	}
	for _, v := range []int{4, 5} {
		for _, obfs := range []string{"", "http"} {
			t.Run(fmt.Sprintf("v%d/%s", v, obfs), func(t *testing.T) {
				users := m4Users(2)
				router := &echoRouter{seen: make(chan adapter.InboundContext, 2)}
				_, addr := m4ListenerWithObfs(t, v, "", obfs, users, router)
				client := m4StartMihomoWithObfs(t, binary, addr, users[0].PSK, v, "", obfs)
				if err := m4MihomoEcho(client, []byte("rc2-v45-isolated-tcp")); err != nil {
					t.Fatal(err)
				}
				select {
				case meta := <-router.seen:
					if meta.User != users[0].Name {
						t.Fatal("incorrect authenticated user")
					}
				case <-time.After(3 * time.Second):
					t.Fatal("request did not reach the configured router")
				}
				mismatched := "http"
				if obfs == "http" {
					mismatched = ""
				}
				bad := m4StartMihomoWithObfs(t, binary, addr, users[0].PSK, v, "", mismatched)
				if err := m4MihomoEcho(bad, []byte("must-not-forward")); err == nil {
					t.Fatal("client using the wrong transport was accepted")
				}
				select {
				case <-router.seen:
					t.Fatal("mismatched transport reached the router")
				default:
				}
			})
		}
	}
}
