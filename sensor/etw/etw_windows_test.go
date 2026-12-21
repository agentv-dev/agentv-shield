package etw

import (
	"errors"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// Without elevation the real StartTrace must refuse with ErrNeedAdmin; when
// run elevated, a session starts, delivers process events and stops.
func TestStartSession(t *testing.T) {
	s, err := Start("AgentVShieldSensorTest", []Provider{{GUID: KernelProcess, Keywords: KeywordProcess}})
	if !windows.GetCurrentProcessToken().IsElevated() {
		if !errors.Is(err, ErrNeedAdmin) {
			t.Fatalf("unelevated: want ErrNeedAdmin, got %v", err)
		}
		t.Skip("not elevated: verified the access check only")
	}
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan uint32, 64)
	go func() {
		_ = s.Consume(func(r *EventRecord) {
			if r.Header.ProviderID == KernelProcess && r.Header.ID == EventProcStart {
				if pid, ok := Uint32(r, "ProcessID"); ok {
					select {
					case got <- pid:
					default:
					}
				}
			}
		})
	}()
	time.Sleep(time.Second)
	cmd, _ := windows.UTF16PtrFromString(`C:\Windows\System32\cmd.exe /c exit`)
	var si windows.StartupInfo
	var pi windows.ProcessInformation
	if err := windows.CreateProcess(nil, cmd, nil, nil, false, windows.CREATE_NO_WINDOW, nil, nil, &si, &pi); err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(pi.Process)
	defer windows.CloseHandle(pi.Thread)
	deadline := time.After(10 * time.Second)
	for {
		select {
		case pid := <-got:
			if pid == pi.ProcessId {
				s.Stop()
				return
			}
		case <-deadline:
			s.Stop()
			t.Fatal("no ProcessStart event for the child")
		}
	}
}
