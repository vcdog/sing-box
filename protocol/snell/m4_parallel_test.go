//go:build xboard_snell_preview

package snell

import (
	"bytes"
	"fmt"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// Bounded mixed-load pilot: four concurrent fresh physical connections,
// exactly 100 valid and 100 unmatched PSKs per profile, no public targets.
// This measures native loopback authentication plus a 512-byte TCP echo.
// It is not a sustained or server-only performance/SLA test.
func TestM4PSKParallelMatrix(t *testing.T){
	if testing.Short(){t.Skip("parallel performance pilot")}
	const workers=4
	const samples=100
	type sample struct{valid bool; elapsed time.Duration; err error}
	for _,tc:=range []struct{version int;mode,name string}{{5,"","v5"},{6,"default","v6-default"},{6,"unshaped","v6-unshaped"}}{
		for _,size:=range []int{500,1000,2000}{
			t.Run(fmt.Sprintf("%s/%d",tc.name,size),func(t *testing.T){
				users:=m4Users(size)
				r:=&m4BenchRouter{}
				_,addr:=m4Listener(t,tc.version,tc.mode,users,r)
				payload:=bytes.Repeat([]byte("x"),512)
				results:=make(chan sample,2*samples)
				var before,after runtime.MemStats
				runtime.ReadMemStats(&before)
				start:=time.Now()
				var wg sync.WaitGroup
				for worker:=0;worker<workers;worker++{
					wg.Add(1)
					go func(){
						defer wg.Done()
						for j:=0;j<2*samples/workers;j++{
							valid:=(j+worker)%2==0
							key:=strings.Repeat("f",64)
							if valid{key=users[(worker*size/workers+j*37)%size].PSK}
							begin:=time.Now()
							_,err:=m4RoundTrip(addr,tc.version,tc.mode,key,payload,false)
							results<-sample{valid,time.Since(begin),err}
						}
					}()
				}
				wg.Wait()
				close(results)
				elapsed:=time.Since(start)
				runtime.ReadMemStats(&after)
				positive,negative:=make([]time.Duration,0,samples),make([]time.Duration,0,samples)
				for s:=range results{
					if s.valid{
						if s.err!=nil{t.Errorf("valid handshake failed: %v",s.err)}
						positive=append(positive,s.elapsed)
					}else{
						if !m4Closed(s.err){t.Errorf("invalid handshake not explicitly closed: %v",s.err)}
						negative=append(negative,s.elapsed)
					}
				}
				if len(positive)!=samples||len(negative)!=samples||r.routed.Load()!=samples{t.Fatalf("unexpected sample/routed counts %d/%d/%d",len(positive),len(negative),r.routed.Load())}
				for _,series:=range []struct{valid bool;values []time.Duration}{{true,positive},{false,negative}}{
					sort.Slice(series.values,func(i,j int)bool{return series.values[i]<series.values[j]})
					t.Logf("M4_PARALLEL version=%d mode=%q users=%d valid=%t samples=%d concurrency=4 p50=%s p95=%s p99=%s max=%s",tc.version,tc.mode,size,series.valid,samples,series.values[49],series.values[94],series.values[98],series.values[99])
				}
				t.Logf("M4_PARALLEL_TOTAL version=%d mode=%q users=%d attempts_per_second=%.2f alloc_bytes=%d heap_after_bytes=%d wall=%s",tc.version,tc.mode,size,float64(2*samples)/elapsed.Seconds(),after.TotalAlloc-before.TotalAlloc,after.HeapAlloc,elapsed)
			})
		}
	}
}
