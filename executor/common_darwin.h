// Adapted from SyzGenPlusPlus
#include <IOKit/IOKitLib.h>
#include <errno.h>
#include <string.h>
#include <mach/mach.h>

#include <CoreFoundation/CoreFoundation.h>

struct async_reference {
	mach_port_t port;
	void (*fptr)(void);
	uint64 something;
};

// A service that was attached but never registered (IOAVBFamily's IOAVBNub, made by
// a driver that publishes it only once hardware shows up) is not matched by
// IOServiceMatching, yet IOServiceOpen on it works. Fall back to a walk of the
// service plane; the walk is slow, so its result (found or not) is cached per name.
#define SYZ_UNREG_CACHE 16
static struct {
	char name[64];
	io_service_t svc;
} syz_unreg_cache[SYZ_UNREG_CACHE];

static io_service_t syz_service_by_walk(const char* service_name)
{
	int i, free_slot = -1;
	for (i = 0; i < SYZ_UNREG_CACHE; i++) {
		if (syz_unreg_cache[i].name[0] == 0) {
			if (free_slot < 0)
				free_slot = i;
			continue;
		}
		if (strncmp(syz_unreg_cache[i].name, service_name, sizeof(syz_unreg_cache[i].name)) == 0) {
			if (syz_unreg_cache[i].svc)
				IOObjectRetain(syz_unreg_cache[i].svc);
			return syz_unreg_cache[i].svc;
		}
	}
	io_iterator_t it = MACH_PORT_NULL;
	io_service_t found = MACH_PORT_NULL, o;
	if (IORegistryCreateIterator(kIOMainPortDefault, kIOServicePlane, kIORegistryIterateRecursively, &it) == KERN_SUCCESS) {
		while ((o = IOIteratorNext(it)) != MACH_PORT_NULL) {
			if (IOObjectConformsTo(o, service_name)) {
				found = o;
				break;
			}
			IOObjectRelease(o);
		}
		IOObjectRelease(it);
	}
	if (free_slot >= 0 && strlen(service_name) < sizeof(syz_unreg_cache[0].name)) {
		strcpy(syz_unreg_cache[free_slot].name, service_name);
		syz_unreg_cache[free_slot].svc = found;
		if (found)
			IOObjectRetain(found);
	}
	return found;
}

static long __attribute__((unused)) syz_IOServiceOpen(volatile long name, volatile int typ, volatile long port)
{
	const char* service_name = (const char*)name;
	io_connect_t* port_ptr = (io_connect_t*)port;
	if (service_name == NULL || port_ptr == NULL)
		return -1;

	io_service_t service = IOServiceGetMatchingService(kIOMainPortDefault,
							   IOServiceMatching(service_name));
	if (!service)
		service = syz_service_by_walk(service_name);
	if (!service) {
		// A service that never called registerService() is not returned by
		// matching, but it is in the registry and can be opened (IOAVBNub in
		// a VM, whose network cards have locally administered MACs).
		io_iterator_t it = 0;
		if (IORegistryCreateIterator(kIOMainPortDefault, kIOServicePlane,
					     kIORegistryIterateRecursively, &it) == KERN_SUCCESS) {
			io_object_t o;
			while ((o = IOIteratorNext(it))) {
				if (IOObjectConformsTo(o, service_name)) {
					service = o;
					break;
				}
				IOObjectRelease(o);
			}
			IOObjectRelease(it);
		}
	}
	if (!service) {
		return -1;
	}
	kern_return_t kr = IOServiceOpen(service, mach_task_self(), typ, port_ptr);
	IOObjectRelease(service);
	if (kr != kIOReturnSuccess) {
		return kr;
	}
	return 0;
}

static long __attribute__((unused)) syz_IOServiceClose(volatile long arg)
{
	io_connect_t port = (io_connect_t)arg;
	return IOServiceClose(port);
}

// IOConnectSetCFProperties / IORegistryEntrySetCFProperties take a CF object, so the
// plist the grammar produced (XML, NUL-terminated) is parsed here with CoreFoundation
// and re-serialized by IOKitLib; the kernel then hands the object to the entry's
// setProperties override. Bytes CF cannot parse are sent as an OSData.
static CFTypeRef syz_plist_from_bytes(const char* buf, size_t len)
{
	while (len > 0 && buf[len - 1] == 0)
		len--;
	CFDataRef d = CFDataCreate(kCFAllocatorDefault, (const UInt8*)buf, len);
	if (d == NULL)
		return NULL;
	CFTypeRef obj = CFPropertyListCreateWithData(kCFAllocatorDefault, d, kCFPropertyListImmutable, NULL, NULL);
	if (obj == NULL)
		return d;
	CFRelease(d);
	return obj;
}

static long __attribute__((unused)) syz_IOConnectSetCFProperties(volatile long port, volatile long props, volatile long len)
{
	if ((const char*)props == NULL)
		return -1;
	CFTypeRef obj = syz_plist_from_bytes((const char*)props, (size_t)len);
	if (obj == NULL)
		return -1;
	kern_return_t kr = IOConnectSetCFProperties((io_connect_t)port, obj);
	CFRelease(obj);
	if (kr != kIOReturnSuccess) {
		errno = kr;
		return -1;
	}
	return 0;
}

static long __attribute__((unused)) syz_IORegistryEntrySetCFProperties(volatile long name, volatile long props, volatile long len)
{
	const char* service_name = (const char*)name;
	if (service_name == NULL || (const char*)props == NULL)
		return -1;
	io_service_t service = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching(service_name));
	if (!service)
		service = syz_service_by_walk(service_name);
	if (!service) {
		errno = ENOENT;
		return -1;
	}
	CFTypeRef obj = syz_plist_from_bytes((const char*)props, (size_t)len);
	if (obj == NULL) {
		IOObjectRelease(service);
		return -1;
	}
	kern_return_t kr = IORegistryEntrySetCFProperties(service, obj);
	CFRelease(obj);
	IOObjectRelease(service);
	if (kr != kIOReturnSuccess) {
		errno = kr;
		return -1;
	}
	return 0;
}

static long check_input(long scalar_input, long scalar_inputCnt, long inband_input, long inband_inputCnt,
			long scalar_output, long scalar_outputCnt, long ool_output, long ool_output_size)
{
	if ((const uint64*)scalar_input == NULL && (uint32)scalar_inputCnt != 0)
		return 1;
	if ((const void*)inband_input == NULL && (size_t)inband_inputCnt != 0)
		return 1;
	// A NULL output with a count pointer is how a selector says "no output":
	// IOKit only writes through the buffer when the count is non-zero. Rejecting
	// on the pointer alone dropped every grammar-valid call to such selectors
	// before it reached the kernel. Reading the count is safe here: the call runs
	// under NONFAILING, so a bad count pointer faults recoverably.
	if ((uint64*)scalar_output == NULL && (uint32*)scalar_outputCnt != NULL &&
	    *(uint32*)scalar_outputCnt != 0)
		return 1;
	if ((void*)ool_output == NULL && (size_t*)ool_output_size != NULL &&
	    *(size_t*)ool_output_size != 0)
		return 1;
	return 0;
}

#if SYZ_EXECUTOR
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>

// Index of the call being executed on this thread, set by execute_call().
static __thread int syz_iokit_call_index = -1;

// IOKit outputs never reach the manager: CallInfo carries only the error. When
// SYZ_IOKIT_OUTPUT_LOG names a file, append one JSON line per IOConnectCall*
// with the request id (the manager's ExecRequest id), call index, selector,
// IOReturn and the scalar/struct outputs, so freq_lab can join them with its
// records. The pointers were already used by IOKit, and this runs under
// NONFAILING, so reading them is safe.
static void log_iokit_outputs(uint32 selector, kern_return_t kr, const uint64* scalar_out, const uint32* scalar_cnt,
			      const void* struct_out, const size_t* struct_cnt)
{
	static const char* path = (const char*)-1;
	if (path == (const char*)-1)
		path = getenv("SYZ_IOKIT_OUTPUT_LOG");
	if (path == NULL)
		return;
	enum { kMaxScalars = 16,
	       kMaxStructBytes = 4096 };
	char buf[512 + kMaxScalars * 24 + kMaxStructBytes * 2];
	size_t n = snprintf(buf, sizeof(buf), "{\"req\":%llu,\"call\":%d,\"sel\":%u,\"kr\":%d,\"scalar_out\":[",
			    (unsigned long long)request_id, syz_iokit_call_index, selector, kr);
	uint32 ns = (scalar_out && scalar_cnt) ? *scalar_cnt : 0;
	if (ns > kMaxScalars)
		ns = kMaxScalars;
	for (uint32 i = 0; i < ns; i++)
		n += snprintf(buf + n, sizeof(buf) - n, "%s%llu", i ? "," : "", (unsigned long long)scalar_out[i]);
	n += snprintf(buf + n, sizeof(buf) - n, "],\"struct_out\":\"");
	size_t nb = (struct_out && struct_cnt) ? *struct_cnt : 0;
	size_t full = nb;
	if (nb > kMaxStructBytes)
		nb = kMaxStructBytes;
	for (size_t i = 0; i < nb; i++)
		n += snprintf(buf + n, sizeof(buf) - n, "%02x", ((const uint8*)struct_out)[i]);
	n += snprintf(buf + n, sizeof(buf) - n, "\",\"struct_out_size\":%zu}\n", full);
	if (n >= sizeof(buf))
		n = sizeof(buf) - 1;
	int fd = open(path, O_WRONLY | O_APPEND | O_CREAT, 0644);
	if (fd < 0)
		return;
	if (write(fd, buf, n) > 0)
		fsync(fd);
	close(fd);
}
#define LOG_IOKIT_OUTPUTS(sel, kr, so, sc, oo, oc) log_iokit_outputs(sel, kr, so, sc, oo, oc)
#else
#define LOG_IOKIT_OUTPUTS(sel, kr, so, sc, oo, oc)
#endif

static long __attribute__((unused)) syz_IOConnectCallMethod(volatile long arg0, volatile long arg1, volatile long arg2, volatile long arg3,
							    volatile long arg4, volatile long arg5, volatile long arg6, volatile long arg7, volatile long arg8,
							    volatile long arg9)
{
	long ret;

	// Avoid SIGSEG
	if (check_input(arg2, arg3, arg4, arg5, arg6, arg7, arg8, arg9)) {
		// Say so: otherwise errno is whatever the last call left behind, and a
		// rejected call reads in the log as a kernel error it never produced.
		errno = EINVAL;
		return -1;
	}

#if defined(SYZ_DATA_OFFSET) && defined(SYZ_NUM_PAGES) && defined(SYZ_PAGE_SIZE)
	// Measurement builds only (syz-dev): keep struct inputs over 4 KiB inside the
	// mapped data area. Above 4 KiB the kernel hands the method an IOMemoryDescriptor
	// on our own range, and IOHIDResourceDeviceUserClient::createDevice reads it
	// without checking prepare(): a range syzkaller's size mutation stretched past the
	// mapping panics the guest (IOGMD "not wired for the IODMACommand"), cutting the
	// trial short. Campaign builds keep the unclamped call so that bug class stays
	// findable.
	if ((size_t)arg5 > 4096) {
		uintptr_t lo = (uintptr_t)SYZ_DATA_OFFSET, hi = lo + (uintptr_t)SYZ_NUM_PAGES * SYZ_PAGE_SIZE;
		uintptr_t p = (uintptr_t)arg4;
		if (p < lo || p >= hi) {
			errno = EINVAL;
			return -1;
		}
		if ((size_t)arg5 > hi - p)
			arg5 = (long)(hi - p);
	}
#endif
	ret = IOConnectCallMethod((mach_port_t)arg0, (uint32)arg1,
				  (const uint64*)arg2, (uint32)arg3,
				  (const void*)arg4, (size_t)arg5,
				  (uint64*)arg6, (uint32*)arg7,
				  (void*)arg8, (size_t*)arg9);
	LOG_IOKIT_OUTPUTS((uint32)arg1, ret, (const uint64*)arg6, (const uint32*)arg7, (const void*)arg8, (const size_t*)arg9);
	errno = ret;
	if (ret != 0)
		return -1;
	return 0;
}

// syz_IOConnectCallMethodConn: the same call, but on success it returns the
// connection itself. A grammar declares it returning a sub-typed connection
// resource (io_connect_X_after_N), so calls that need selector N to have run
// first on the connection -- a state guard, e.g. "kIOReturnNotOpen until open"
// -- take that resource and syzkaller orders them after it.
static long __attribute__((unused)) syz_IOConnectCallMethodConn(volatile long arg0, volatile long arg1, volatile long arg2, volatile long arg3,
								volatile long arg4, volatile long arg5, volatile long arg6, volatile long arg7, volatile long arg8,
								volatile long arg9)
{
	long ret = syz_IOConnectCallMethod(arg0, arg1, arg2, arg3, arg4, arg5, arg6, arg7, arg8, arg9);
	if (ret != 0)
		return -1;
	return arg0;
}

// syz_IOServiceOpenCall: open a service and run one method on the new connection;
// returns the connection when both succeed (closing it otherwise). It produces a
// sub-typed connection (io_connect_X_after_N) from nothing: syzkaller does not
// create a resource while creating another, so a producer that itself needs an
// open connection (syz_IOConnectCallMethodConn) often gets a dead one when a
// program is generated from scratch. The service name and type come in a struct
// so the call fits the executor's 10 arguments:
//   struct { const char* name; uint32 type; }
struct syz_iokit_open_req {
	const char* name;
	uint32 type;
};

static long __attribute__((unused)) syz_IOServiceOpenCall(volatile long req, volatile long arg1, volatile long arg2, volatile long arg3,
							  volatile long arg4, volatile long arg5, volatile long arg6, volatile long arg7, volatile long arg8,
							  volatile long arg9)
{
	const struct syz_iokit_open_req* r = (const struct syz_iokit_open_req*)req;
	if (r == NULL || r->name == NULL)
		return -1;
	io_connect_t conn = MACH_PORT_NULL;
	long kr = syz_IOServiceOpen((long)r->name, r->type, (long)&conn);
	if (kr != 0 || conn == MACH_PORT_NULL) {
		errno = kr ? kr : ENOENT;
		return -1;
	}
	if (syz_IOConnectCallMethod(conn, arg1, arg2, arg3, arg4, arg5, arg6, arg7, arg8, arg9) != 0) {
		int e = errno;
		IOServiceClose(conn);
		errno = e;
		return -1;
	}
	return conn;
}

// syz_IOServiceOpenNewest: open the most recently registered service matching a
// class name. A call that creates a service (IOHIDResourceDeviceUserClient's
// createDevice, a virtual keyboard posted by IOHIDSystem) makes a new instance;
// IOServiceGetMatchingService would return the first one, often a pre-existing
// device. The first argument is the producer's (sub-typed) connection: unused here,
// it makes syzkaller run the producer first. One attempt, no waiting: the services
// these producers publish are registered by the time the call returns (and a wait
// costs every program whose producer failed).
static long __attribute__((unused)) syz_IOServiceOpenNewest(volatile long dep, volatile long name, volatile int typ, volatile long port)
{
	const char* service_name = (const char*)name;
	io_connect_t* port_ptr = (io_connect_t*)port;
	(void)dep;
	if (service_name == NULL || port_ptr == NULL)
		return -1;
	io_iterator_t it = MACH_PORT_NULL;
	if (IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching(service_name), &it) != KERN_SUCCESS)
		return -1;
	io_service_t best = MACH_PORT_NULL, s;
	uint64_t best_id = 0;
	while ((s = IOIteratorNext(it)) != MACH_PORT_NULL) {
		uint64_t id = 0;
		IORegistryEntryGetRegistryEntryID(s, &id);
		if (best == MACH_PORT_NULL || id > best_id) {
			if (best != MACH_PORT_NULL)
				IOObjectRelease(best);
			best = s;
			best_id = id;
		} else {
			IOObjectRelease(s);
		}
	}
	IOObjectRelease(it);
	if (best == MACH_PORT_NULL) {
		errno = ENOENT;
		return -1;
	}
	kern_return_t kr = IOServiceOpen(best, mach_task_self(), typ, port_ptr);
	IOObjectRelease(best);
	if (kr != kIOReturnSuccess) {
		errno = kr;
		return -1;
	}
	return 0;
}

static long __attribute__((unused)) syz_IOConnectCallAsyncMethod(volatile long arg0, volatile long arg1, volatile long arg2, volatile long arg3,
								 volatile long arg4, volatile long arg5, volatile long arg6, volatile long arg7, volatile long arg8,
								 volatile long arg9)
{

	long ret;
	mach_port_t p = MACH_PORT_NULL;
	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &p);
	mach_port_insert_right(mach_task_self(), p, p, MACH_MSG_TYPE_MAKE_SEND);

	struct async_reference async_ref = {0};
	async_ref.port = p;

	// Avoid SIGSEG
	if (check_input(arg2, arg3, arg4, arg5, arg6, arg7, arg8, arg9)) {
		// Say so: otherwise errno is whatever the last call left behind, and a
		// rejected call reads in the log as a kernel error it never produced.
		errno = EINVAL;
		return -1;
	}

	ret = IOConnectCallAsyncMethod((mach_port_t)arg0, (uint32)arg1,
				       p, (uint64*)&async_ref, 1,
				       (const uint64*)arg2, (uint32)arg3,
				       (const void*)arg4, (size_t)arg5,
				       (uint64*)arg6, (uint32*)arg7,
				       (void*)arg8, (size_t*)arg9);
	LOG_IOKIT_OUTPUTS((uint32)arg1, ret, (const uint64*)arg6, (const uint32*)arg7, (const void*)arg8, (const size_t*)arg9);
	errno = ret;
	if (ret != 0)
		return -1;
	return 0;
}

// Traps hand six raw words straight to the handler with no marshalling, so
// unlike IOConnectCallMethod there is deliberately no check_input() here.
// All seven arities are defined so descriptions can name any of them.
#define SYZ_IOCONNECT_TRAP(call)    \
	kern_return_t kr = (call);  \
	errno = kr;                 \
	if (kr != kIOReturnSuccess) \
		return -1;          \
	return 0;

static long __attribute__((unused)) syz_IOConnectTrap0(volatile long port, volatile long index)
{
	SYZ_IOCONNECT_TRAP(IOConnectTrap0((io_connect_t)port, (uint32)index))
}

static long __attribute__((unused)) syz_IOConnectTrap1(volatile long port, volatile long index, volatile long p1)
{
	SYZ_IOCONNECT_TRAP(IOConnectTrap1((io_connect_t)port, (uint32)index, (uintptr_t)p1))
}

static long __attribute__((unused)) syz_IOConnectTrap2(volatile long port, volatile long index, volatile long p1, volatile long p2)
{
	SYZ_IOCONNECT_TRAP(IOConnectTrap2((io_connect_t)port, (uint32)index, (uintptr_t)p1, (uintptr_t)p2))
}

static long __attribute__((unused)) syz_IOConnectTrap3(volatile long port, volatile long index, volatile long p1, volatile long p2, volatile long p3)
{
	SYZ_IOCONNECT_TRAP(IOConnectTrap3((io_connect_t)port, (uint32)index, (uintptr_t)p1, (uintptr_t)p2, (uintptr_t)p3))
}

static long __attribute__((unused)) syz_IOConnectTrap4(volatile long port, volatile long index, volatile long p1, volatile long p2, volatile long p3, volatile long p4)
{
	SYZ_IOCONNECT_TRAP(IOConnectTrap4((io_connect_t)port, (uint32)index, (uintptr_t)p1, (uintptr_t)p2, (uintptr_t)p3, (uintptr_t)p4))
}

static long __attribute__((unused)) syz_IOConnectTrap5(volatile long port, volatile long index, volatile long p1, volatile long p2, volatile long p3, volatile long p4, volatile long p5)
{
	SYZ_IOCONNECT_TRAP(IOConnectTrap5((io_connect_t)port, (uint32)index, (uintptr_t)p1, (uintptr_t)p2, (uintptr_t)p3, (uintptr_t)p4, (uintptr_t)p5))
}

static long __attribute__((unused)) syz_IOConnectTrap6(volatile long port, volatile long index, volatile long p1, volatile long p2, volatile long p3, volatile long p4, volatile long p5, volatile long p6)
{
	SYZ_IOCONNECT_TRAP(IOConnectTrap6((io_connect_t)port, (uint32)index, (uintptr_t)p1, (uintptr_t)p2, (uintptr_t)p3, (uintptr_t)p4, (uintptr_t)p5, (uintptr_t)p6))
}

// Entitlement table of the Pishi helper kext (pishi_entitle.h in the Pishi tree).
//
// Each syz_entitle_* call is one PISHI_IOCTL_ENT_SET: it sets the value the
// hooked entitlement / privilege checks see for one name, for this process
// only. The first call of a process opens the window (PISHI_IOCTL_ENT_BEGIN,
// which also empties the table); it stays open until the process exits. A
// name with no call keeps its real answer. The device may be absent or too
// old (no Pishi, or a Pishi without the table): the calls then fail and the
// program runs with its real entitlements.
#include <fcntl.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define SYZ_ENT_BOOL 1
#define SYZ_ENT_STRING 2
#define SYZ_ENT_NUMBER 3
#define SYZ_ENT_DICT 4

// Limits of the kernel side; longer inputs are cut here and rejected there.
#define SYZ_ENT_MAX_NAME 127
#define SYZ_ENT_MAX_PATH 255
#define SYZ_ENT_MAX_STRING 1024

struct syz_ent_set {
	uint32 type;
	uint32 name_len;
	uint32 path_len;
	uint32 data_len;
	// name, then path, then data
};

struct syz_ent_desc {
	uint64 ptr;
	uint64 len;
};

#define SYZ_ENT_IOCTL_BEGIN _IO('K', 70)
#define SYZ_ENT_IOCTL_SET _IOW('K', 71, struct syz_ent_desc)

// The executor replaces this with the configured coverage device.
static const char* syz_entitle_device = "/dev/pishi";
static int syz_entitle_fd = -1;
static int syz_entitle_pid; // the process that owns the window
static char syz_entitle_lock;

// Returns the device descriptor with this process's window open, or -1.
static int syz_entitle_window(void)
{
	while (__atomic_test_and_set(&syz_entitle_lock, __ATOMIC_ACQUIRE))
		usleep(10);
	int fd = syz_entitle_fd;
	if (fd == -1) {
		int low = open(syz_entitle_device, O_RDWR);
		if (low != -1) {
			// Out of the range the program's own descriptors use, so that a
			// fuzzed close() or dup2() is unlikely to hit it.
			fd = fcntl(low, F_DUPFD_CLOEXEC, 100);
			close(low);
			syz_entitle_fd = fd;
		}
	}
	if (fd != -1 && syz_entitle_pid != getpid()) {
		if (ioctl(fd, SYZ_ENT_IOCTL_BEGIN) == 0)
			syz_entitle_pid = getpid();
		else
			fd = -1;
	}
	__atomic_clear(&syz_entitle_lock, __ATOMIC_RELEASE);
	return fd;
}

static long syz_entitle_set(uint32 type, const char* name, const char* path, const void* data, size_t data_len)
{
	char buf[sizeof(struct syz_ent_set) + SYZ_ENT_MAX_NAME + 1 + SYZ_ENT_MAX_PATH + 1 + SYZ_ENT_MAX_STRING + 1];
	struct syz_ent_set h;
	if (name == NULL || (data == NULL && data_len != 0)) {
		errno = EINVAL;
		return -1;
	}
	h.type = type;
	h.name_len = strnlen(name, SYZ_ENT_MAX_NAME + 1);
	h.path_len = path ? strnlen(path, SYZ_ENT_MAX_PATH + 1) : 0;
	h.data_len = data_len;
	char* p = buf;
	memcpy(p, &h, sizeof(h));
	p += sizeof(h);
	memcpy(p, name, h.name_len);
	p += h.name_len;
	if (h.path_len)
		memcpy(p, path, h.path_len);
	p += h.path_len;
	if (data_len)
		memcpy(p, data, data_len);
	p += data_len;

	int fd = syz_entitle_window();
	if (fd == -1) {
		errno = ENODEV;
		return -1;
	}
	struct syz_ent_desc desc;
	desc.ptr = (uint64)(uintptr_t)buf;
	desc.len = p - buf;
	return ioctl(fd, SYZ_ENT_IOCTL_SET, &desc);
}

static long syz_entitle_set_bool(const char* name, const char* path, long val)
{
	uint8 v = val != 0;
	return syz_entitle_set(SYZ_ENT_BOOL, name, path, &v, 1);
}

static long syz_entitle_set_str(const char* name, const char* path, const char* val)
{
	if (val == NULL) {
		errno = EINVAL;
		return -1;
	}
	return syz_entitle_set(SYZ_ENT_STRING, name, path, val, strnlen(val, SYZ_ENT_MAX_STRING + 1));
}

static long syz_entitle_set_num(const char* name, const char* path, long val)
{
	int64_t v = val; // the kernel side reads 8 bytes, little-endian
	return syz_entitle_set(SYZ_ENT_NUMBER, name, path, &v, sizeof(v));
}

// A missing or empty path would set the name's own value: a key call needs a path.
static const char* syz_entitle_key_path(volatile long path)
{
	const char* p = (const char*)path;
	return (p == NULL || p[0] == 0) ? NULL : p;
}

#define SYZ_ENTITLE_KEY(path, call)                            \
	{                                                      \
		const char* key_path = syz_entitle_key_path(path); \
		if (key_path == NULL) {                            \
			errno = EINVAL;                                \
			return -1;                                     \
		}                                                  \
		return call;                                       \
	}

static long __attribute__((unused)) syz_entitle_bool(volatile long name, volatile long val)
{
	return syz_entitle_set_bool((const char*)name, NULL, val);
}

static long __attribute__((unused)) syz_entitle_str(volatile long name, volatile long val)
{
	return syz_entitle_set_str((const char*)name, NULL, (const char*)val);
}

static long __attribute__((unused)) syz_entitle_num(volatile long name, volatile long val)
{
	return syz_entitle_set_num((const char*)name, NULL, val);
}

static long __attribute__((unused)) syz_entitle_dict(volatile long name)
{
	return syz_entitle_set(SYZ_ENT_DICT, (const char*)name, NULL, NULL, 0);
}

static long __attribute__((unused)) syz_entitle_key_bool(volatile long name, volatile long path, volatile long val)
{
	SYZ_ENTITLE_KEY(path, syz_entitle_set_bool((const char*)name, key_path, val))
}

static long __attribute__((unused)) syz_entitle_key_str(volatile long name, volatile long path, volatile long val)
{
	SYZ_ENTITLE_KEY(path, syz_entitle_set_str((const char*)name, key_path, (const char*)val))
}

static long __attribute__((unused)) syz_entitle_key_num(volatile long name, volatile long path, volatile long val)
{
	SYZ_ENTITLE_KEY(path, syz_entitle_set_num((const char*)name, key_path, val))
}

static long __attribute__((unused)) syz_entitle_key_dict(volatile long name, volatile long path)
{
	SYZ_ENTITLE_KEY(path, syz_entitle_set(SYZ_ENT_DICT, (const char*)name, key_path, NULL, 0))
}
