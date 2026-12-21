// Package etw is a minimal real-time ETW consumer for the AgentV Shield
// sensor: it starts a private session for the Kernel-Process and
// Kernel-File providers and hands decoded events to a callback.
//
// Starting a session needs administrator rights (or membership of the
// Performance Log Users group). Event fields are read by name through TDH
// (tdh.dll), so the code does not depend on a fixed event layout.
package etw

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	advapi32           = windows.NewLazySystemDLL("advapi32.dll")
	tdh                = windows.NewLazySystemDLL("tdh.dll")
	procStartTraceW    = advapi32.NewProc("StartTraceW")
	procControlTraceW  = advapi32.NewProc("ControlTraceW")
	procEnableTraceEx2 = advapi32.NewProc("EnableTraceEx2")
	procOpenTraceW     = advapi32.NewProc("OpenTraceW")
	procProcessTrace   = advapi32.NewProc("ProcessTrace")
	procCloseTrace     = advapi32.NewProc("CloseTrace")
	procTdhGetProperty = tdh.NewProc("TdhGetProperty")
	procTdhGetPropSize = tdh.NewProc("TdhGetPropertySize")
	errAccess          = syscall.Errno(5)
	errAlreadyExists   = syscall.Errno(183)
	errInvalidHandle   = ^uint64(0)
)

const (
	controlStop        = 1
	realTimeMode       = 0x00000100
	tracedGUID         = 0x00020000
	processRealTime    = 0x00000100
	processEventRecord = 0x10000000
	enableProvider     = 1
	levelVerbose       = 5
)

// Providers and keywords (from the providers' manifests).
var (
	KernelProcess = windows.GUID{Data1: 0x22FB2CD6, Data2: 0x0E7B, Data3: 0x422B, Data4: [8]byte{0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16}}
	KernelFile    = windows.GUID{Data1: 0xEDD08927, Data2: 0x9CC4, Data3: 0x4E65, Data4: [8]byte{0xB9, 0x70, 0xC2, 0x56, 0x0F, 0xB5, 0xC2, 0x89}}
)

const (
	KeywordProcess  = 0x10 // WINEVENT_KEYWORD_PROCESS
	KeywordFileName = 0x10 // KERNEL_FILE_KEYWORD_FILENAME
	KeywordCreate   = 0x80 // KERNEL_FILE_KEYWORD_CREATE
	EventProcStart  = 1    // Kernel-Process ProcessStart
	EventProcStop   = 2    // Kernel-Process ProcessStop
	EventFileCreate = 12   // Kernel-File Create
)

type wnodeHeader struct {
	BufferSize        uint32
	ProviderID        uint32
	HistoricalContext uint64
	TimeStamp         int64
	GUID              windows.GUID
	ClientContext     uint32
	Flags             uint32
}

type traceProperties struct {
	Wnode               wnodeHeader
	BufferSize          uint32
	MinimumBuffers      uint32
	MaximumBuffers      uint32
	MaximumFileSize     uint32
	LogFileMode         uint32
	FlushTimer          uint32
	EnableFlags         uint32
	AgeLimit            int32
	NumberOfBuffers     uint32
	FreeBuffers         uint32
	EventsLost          uint32
	BuffersWritten      uint32
	LogBuffersLost      uint32
	RealTimeBuffersLost uint32
	LoggerThreadID      uintptr
	LogFileNameOffset   uint32
	LoggerNameOffset    uint32
}

// EventHeader is EVENT_HEADER.
type EventHeader struct {
	Size          uint16
	HeaderType    uint16
	Flags         uint16
	EventProperty uint16
	ThreadID      uint32
	ProcessID     uint32
	TimeStamp     int64
	ProviderID    windows.GUID
	ID            uint16
	Version       uint8
	Channel       uint8
	Level         uint8
	Opcode        uint8
	Task          uint16
	Keyword       uint64
	ProcessorTime uint64
	ActivityID    windows.GUID
}

// EventRecord is EVENT_RECORD.
type EventRecord struct {
	Header            EventHeader
	BufferContext     uint32
	ExtendedDataCount uint16
	UserDataLength    uint16
	ExtendedData      uintptr
	UserData          uintptr
	UserContext       uintptr
}

// eventTraceLogfile is EVENT_TRACE_LOGFILEW; only the fields we set or
// read are named, the rest is padding with the documented layout.
type eventTraceLogfile struct {
	LogFileName   *uint16
	LoggerName    *uint16
	CurrentTime   int64
	BuffersRead   uint32
	ProcessMode   uint32
	_             [88]byte  // EVENT_TRACE CurrentEvent
	_             [280]byte // TRACE_LOGFILE_HEADER
	BufferCB      uintptr
	BufferSize    uint32
	Filled        uint32
	EventsLost    uint32
	_             uint32
	EventRecordCB uintptr
	IsKernelTrace uint32
	_             uint32
	Context       uintptr
}

// Layout checks: a wrong size here would corrupt memory, so refuse to run.
func init() {
	if runtime.GOARCH == "386" || runtime.GOARCH == "arm" {
		return
	}
	if unsafe.Sizeof(traceProperties{}) != 120 || unsafe.Sizeof(EventRecord{}) != 112 || unsafe.Sizeof(eventTraceLogfile{}) != 448 || unsafe.Sizeof(EventHeader{}) != 80 {
		panic("etw: unexpected struct layout")
	}
}

// Session is a running real-time session.
type Session struct {
	name    string
	handle  uint64
	trace   uint64
	closeMu sync.Once
}

// Provider to enable.
type Provider struct {
	GUID     windows.GUID
	Keywords uint64
}

func newProps(name string) ([]byte, *traceProperties) {
	n, _ := windows.UTF16FromString(name)
	size := int(unsafe.Sizeof(traceProperties{})) + len(n)*2
	buf := make([]byte, size)
	p := (*traceProperties)(unsafe.Pointer(&buf[0]))
	p.Wnode.BufferSize = uint32(size)
	p.Wnode.Flags = tracedGUID
	p.Wnode.ClientContext = 1 // QPC timestamps
	p.LogFileMode = realTimeMode
	p.BufferSize = 64 // KB
	p.MinimumBuffers = 4
	p.MaximumBuffers = 32
	p.FlushTimer = 1
	p.LoggerNameOffset = uint32(unsafe.Sizeof(traceProperties{}))
	return buf, p
}

// ErrNeedAdmin is returned when the session cannot be started for lack of rights.
var ErrNeedAdmin = errors.New("starting an ETW session needs an elevated (administrator) prompt, or membership of the Performance Log Users group")

// Start creates (or replaces a stale) session named name with providers.
func Start(name string, providers []Provider) (*Session, error) {
	namep, _ := windows.UTF16PtrFromString(name)
	buf, p := newProps(name)
	var h uint64
	r, _, _ := procStartTraceW.Call(uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(namep)), uintptr(unsafe.Pointer(p)))
	if syscall.Errno(r) == errAlreadyExists {
		// A previous sensor did not stop cleanly: stop it and retry.
		sbuf, sp := newProps(name)
		procControlTraceW.Call(0, uintptr(unsafe.Pointer(namep)), uintptr(unsafe.Pointer(sp)), uintptr(controlStop))
		runtime.KeepAlive(sbuf)
		buf, p = newProps(name)
		r, _, _ = procStartTraceW.Call(uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(namep)), uintptr(unsafe.Pointer(p)))
	}
	runtime.KeepAlive(buf)
	switch syscall.Errno(r) {
	case 0:
	case errAccess:
		return nil, ErrNeedAdmin
	default:
		return nil, fmt.Errorf("StartTrace: %w", syscall.Errno(r))
	}
	s := &Session{name: name, handle: h}
	for _, pr := range providers {
		g := pr.GUID
		r, _, _ := procEnableTraceEx2.Call(uintptr(h), uintptr(unsafe.Pointer(&g)), uintptr(enableProvider), uintptr(levelVerbose), uintptr(pr.Keywords), 0, 0, 0)
		if r != 0 {
			s.Stop()
			return nil, fmt.Errorf("EnableTraceEx2: %w", syscall.Errno(r))
		}
	}
	return s, nil
}

var (
	cbMu      sync.RWMutex
	cbHandler func(*EventRecord)
	cbPtr     = windows.NewCallback(func(rec *EventRecord) uintptr {
		cbMu.RLock()
		h := cbHandler
		cbMu.RUnlock()
		if h != nil {
			h(rec)
		}
		return 0
	})
)

// Consume delivers events to handle until Stop is called. It blocks. Only
// one session can be consumed per process.
func (s *Session) Consume(handle func(*EventRecord)) error {
	cbMu.Lock()
	cbHandler = handle
	cbMu.Unlock()
	namep, _ := windows.UTF16PtrFromString(s.name)
	lf := eventTraceLogfile{LoggerName: namep, ProcessMode: processRealTime | processEventRecord, EventRecordCB: cbPtr}
	r, _, err := procOpenTraceW.Call(uintptr(unsafe.Pointer(&lf)))
	if uint64(r) == errInvalidHandle {
		return fmt.Errorf("OpenTrace: %v", err)
	}
	s.trace = uint64(r)
	h := s.trace
	rc, _, _ := procProcessTrace.Call(uintptr(unsafe.Pointer(&h)), 1, 0, 0)
	runtime.KeepAlive(&lf)
	if rc != 0 && syscall.Errno(rc) != syscall.Errno(1223) { // ERROR_CANCELLED on stop
		return fmt.Errorf("ProcessTrace: %w", syscall.Errno(rc))
	}
	return nil
}

// Stop ends the session; Consume returns.
func (s *Session) Stop() {
	s.closeMu.Do(func() {
		namep, _ := windows.UTF16PtrFromString(s.name)
		buf, p := newProps(s.name)
		procControlTraceW.Call(0, uintptr(unsafe.Pointer(namep)), uintptr(unsafe.Pointer(p)), uintptr(controlStop))
		runtime.KeepAlive(buf)
		if s.trace != 0 {
			procCloseTrace.Call(uintptr(s.trace))
		}
	})
}

type propertyDescriptor struct {
	Name       uintptr
	ArrayIndex uint32
	Reserved   uint32
}

// Property returns the raw bytes of the named top-level property.
func Property(rec *EventRecord, name string) ([]byte, error) {
	n, _ := windows.UTF16PtrFromString(name)
	d := propertyDescriptor{Name: uintptr(unsafe.Pointer(n)), ArrayIndex: ^uint32(0)}
	var size uint32
	r, _, _ := procTdhGetPropSize.Call(uintptr(unsafe.Pointer(rec)), 0, 0, 1, uintptr(unsafe.Pointer(&d)), uintptr(unsafe.Pointer(&size)))
	if r != 0 {
		return nil, syscall.Errno(r)
	}
	if size == 0 || size > 1<<16 {
		return nil, errors.New("bad property size")
	}
	b := make([]byte, size)
	r, _, _ = procTdhGetProperty.Call(uintptr(unsafe.Pointer(rec)), 0, 0, 1, uintptr(unsafe.Pointer(&d)), uintptr(size), uintptr(unsafe.Pointer(&b[0])))
	runtime.KeepAlive(n)
	if r != 0 {
		return nil, syscall.Errno(r)
	}
	return b, nil
}

// Uint32 reads a 32-bit property.
func Uint32(rec *EventRecord, name string) (uint32, bool) {
	b, err := Property(rec, name)
	if err != nil || len(b) < 4 {
		return 0, false
	}
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24, true
}

// String reads a UTF-16 string property.
func String(rec *EventRecord, name string) string {
	b, err := Property(rec, name)
	if err != nil || len(b) < 2 {
		return ""
	}
	u := unsafe.Slice((*uint16)(unsafe.Pointer(&b[0])), len(b)/2)
	return windows.UTF16ToString(u)
}
