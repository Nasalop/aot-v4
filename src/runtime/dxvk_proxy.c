#ifdef __ANDROID__
#include <android/native_window.h>
#endif
#include <time.h>
#include <unistd.h>
#include <errno.h>
#ifdef __aarch64__
#include <arm_neon.h>
#endif
/* PE32 guest -> 64-bit DXVK D3D10/DXGI proxy. Guest COM objects are PX wrappers whose vtable thunks (generated from the DXVK headers,
   d3d10_proxy_gen.inc) convert the guest stdcall frame (32-bit values, 32-bit pointers, 32-bit-layout structs) into a call on the real
   host COM object loaded from libdxvk_*.so. Guest memory is identity-mapped below 4 GB, so POD pointers pass through unchanged. */
#include "shims.h"
extern void *aot_present_window(void);
#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
typedef uint64_t (*fn_t)(CPU *);
#define ARGN(c, n) ((n) == 0 ? (c)->r[1] : (n) == 1 ? (c)->r[2] : (n) == 2 ? (c)->r[8] : (n) == 3 ? (c)->r[9] : LD(uint64_t, (c)->r[4] + 8 + 8 * (n)))
#define A(n) ((uint32_t)ARGN(c, (n)))
#define G32(a, v) ST(uint32_t, (uintptr_t)(a), (uint32_t)(uintptr_t)(v))
void aot_thunk_set_pop(uint64_t addr, int pop);
typedef struct { const char *name; uint8_t n; char k[17]; uint8_t ci[16], ty[16]; uint8_t ret; } PM;
typedef struct { const char *name; int nm; const PM *m; const fn_t *wf; const uint8_t *guid; } PI;
static uint64_t px_call(CPU *c, const PI *pi, int slot);
static void *g_hdev; static int g_flush_slot = -1;
volatile uint64_t aot_frames;   /* presented frames, for the FPS counter */
volatile uint64_t aot_ns[4];    /* wall time the game thread spent blocked: [0] inside Present, [1] waiting for an event/timestamp query */
extern void aot_present_tick(void);   /* android_main.c: frame pacing hint for the Android scheduler */
static inline uint64_t px_now_ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec; }
/* Frame cap. Present is forced to SyncInterval 0 (see px_call_inner), so a menu or loading screen the game would have vsynced ran at 1000-2000 fps: the CPU
   core and the GPU were flat out drawing frames nobody can see, which is a large part of the heat. The cap sleeps off the rest of each frame interval; anything
   that already runs below the cap (gameplay) is untouched. Default 60 fps; fps_cap.txt in the game folder (a number, 0 = off) or AOT_FPS_CAP overrides it. */
/* The thread that presents is the game thread (T3 in the watchdog): it is pegged near 100% all session, so which core it sits on is worth a lot. It is kept on the
   fastest cores (every core whose cpuinfo_max_freq equals the chip's highest: the prime pair on a Snapdragon 8 Elite), free to move between them; nothing else is touched.
   Off with AOT_MAIN_PRIME=0 or a `0` in cpu_main.txt. Every few seconds the core and its clock are logged so the log shows whether it really runs fast. */
#include <sys/syscall.h>
#include <unistd.h>
static long px_rd_long(const char *p) { FILE *f = fopen(p, "r"); if (!f) return -1; long v = -1; if (fscanf(f, "%ld", &v) != 1) v = -1; fclose(f); return v; }
static void px_cpu_place(void) {
  static int init; static uint64_t next_rep, pmask; static int nrep, pon; static long pmx; static __thread int placed;
  if (!init) { init = 1; int on = 1; const char *e = getenv("AOT_MAIN_PRIME");
    if (e && *e) on = atoi(e) != 0; else { FILE *f = fopen("cpu_main.txt", "r"); if (f) { int v; if (fscanf(f, "%d", &v) == 1) on = v != 0; fclose(f); } }
    long n = sysconf(_SC_NPROCESSORS_CONF); if (n > 64) n = 64; long fr[64]; uint64_t mask = 0; char p[96]; long mx = 0;
    for (int i = 0; i < n; i++) { snprintf(p, sizeof p, "/sys/devices/system/cpu/cpu%d/cpufreq/cpuinfo_max_freq", i); fr[i] = px_rd_long(p); if (fr[i] > mx) mx = fr[i]; }
    for (int i = 0; i < n; i++) if (mx > 0 && fr[i] == mx) mask |= 1ull << i;
    pon = on && mask && mask != (n >= 64 ? ~0ull : (1ull << n) - 1); pmask = mask; pmx = mx;
    if (!pon) dprintf(2, "[cpu] game thread placement left to the scheduler (pin %s, prime mask 0x%llx of %ld cpus)\n", on ? "on" : "off", (unsigned long long)mask, n);
  }
  /* Per thread, not once: the thread that presents is not always the same one (the log showed the pinned thread on cpu7 at 4.3 GHz at first, then the presenting thread
     on cpu0-5 at 0.7-2.9 GHz once the game proper started), so every thread that presents gets the mask the first time it does. */
  if (pon && !placed) { placed = 1; long r = syscall(SYS_sched_setaffinity, 0, sizeof pmask, &pmask);
    dprintf(2, "[cpu] presenting thread tid %d %s prime cores mask=0x%llx (max %ld kHz)\n", (int)syscall(SYS_gettid), r == 0 ? "pinned to" : "could NOT be pinned to", (unsigned long long)pmask, pmx); }
  if (pon) {
    unsigned cpu_u = 0;
    if (syscall(SYS_getcpu, &cpu_u, NULL, NULL) == 0 && cpu_u < 64 && !(pmask & (1ull << cpu_u))) {
      syscall(SYS_sched_setaffinity, 0, sizeof pmask, &pmask);
    }
  }
  uint64_t now = px_now_ns();
  if (now >= next_rep && nrep < 40) { next_rep = now + 5000000000ull; nrep++; unsigned cpu_u = 0; int c = syscall(SYS_getcpu, &cpu_u, NULL, NULL) == 0 ? (int)cpu_u : -1; char p[96]; snprintf(p, sizeof p, "/sys/devices/system/cpu/cpu%d/cpufreq/scaling_cur_freq", c);
    long cur = c >= 0 ? px_rd_long(p) : -1; dprintf(2, "[cpu] game thread on cpu%d at %ld MHz\n", c, cur > 0 ? cur / 1000 : -1); }
}
static void px_frame_cap(void) {
  px_cpu_place();
  static int fps = -1; static uint64_t next;
  if (fps < 0) { fps = 60; const char *e = getenv("AOT_FPS_CAP"); if (e && *e) fps = atoi(e);
    else { FILE *f = fopen("fps_cap.txt", "r"); if (f) { int v; if (fscanf(f, "%d", &v) == 1) fps = v; fclose(f); } }
    if (fps < 0) fps = 0; fprintf(stderr, "[gfx] frame cap: %s\n", fps ? "on" : "off"); }
  if (!fps) return;
  uint64_t iv = 1000000000ull / (uint64_t)fps, now = px_now_ns();
  if (!next || now > next + 4 * iv) next = now;           /* first frame, or we fell behind: restart the schedule instead of racing to catch up */
  next += iv;
  if (now < next) { struct timespec ts = { (time_t)(next / 1000000000ull), (long)(next % 1000000000ull) };
    while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL) == -1 && errno == EINTR) {} }
}
#include <sched.h>
#include "d3d10_proxy_gen.inc"
#define NPI ((int)(sizeof PIS / sizeof PIS[0]))
/* ---- where the game thread's time goes: time inside translated code vs time in the D3D proxy ---- */
extern volatile uint64_t aot_perf_shim, aot_perf_shim_n;
/* ---- per-second game-thread profile: where wall time goes (running / waiting for a CPU / blocked) and, when the kernel allows it, hardware counters.
   Hardware counters need perf_event_open for our own thread; stock Android often refuses it, in which case one line says so and the scheduler numbers still print. */
#include <linux/perf_event.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <errno.h>
#ifndef RUSAGE_THREAD
#define RUSAGE_THREAD 1
#endif
static int hw_fd[6] = { -1, -1, -1, -1, -1, -1 }, hw_idx[6], hw_nopen, hw_tid, hw_init_done;
static const char *const hw_nm[6] = { "cycles", "instr", "br-miss", "L1i-miss", "iTLB-miss", "L1d-miss" };
static int hw_open_ev(uint32_t type, uint64_t cfg, int leader) {
  struct perf_event_attr a; memset(&a, 0, sizeof a); a.type = type; a.size = sizeof a; a.config = cfg; a.exclude_kernel = 1; a.exclude_hv = 1; a.disabled = leader < 0;
  a.read_format = PERF_FORMAT_GROUP | PERF_FORMAT_TOTAL_TIME_ENABLED | PERF_FORMAT_TOTAL_TIME_RUNNING;
  return (int)syscall(SYS_perf_event_open, &a, 0, -1, leader, 0);
}
static void hw_init(void) {
  hw_init_done = 1; hw_tid = (int)syscall(SYS_gettid);
  const uint64_t C = PERF_COUNT_HW_CACHE_OP_READ << 8 | (uint64_t)PERF_COUNT_HW_CACHE_RESULT_MISS << 16;
  static const struct { uint32_t t; uint64_t c; } ev[6] = { { PERF_TYPE_HARDWARE, PERF_COUNT_HW_CPU_CYCLES }, { PERF_TYPE_HARDWARE, PERF_COUNT_HW_INSTRUCTIONS }, { PERF_TYPE_HARDWARE, PERF_COUNT_HW_BRANCH_MISSES },
    { PERF_TYPE_HW_CACHE, 0 }, { PERF_TYPE_HW_CACHE, 0 }, { PERF_TYPE_HW_CACHE, 0 } };
  const uint64_t cc[6] = { 0, 0, 0, PERF_COUNT_HW_CACHE_L1I | C, PERF_COUNT_HW_CACHE_ITLB | C, PERF_COUNT_HW_CACHE_L1D | C };
  for (int k = 0; k < 6; k++) {
    int fd = hw_open_ev(ev[k].t, k >= 3 ? cc[k] : ev[k].c, k ? hw_fd[0] : -1);
    if (k == 0 && fd < 0) { int e = errno; FILE *f = fopen("/proc/sys/kernel/perf_event_paranoid", "r"); int pr = -9; if (f) { if (fscanf(f, "%d", &pr) != 1) pr = -9; fclose(f); }
      fprintf(stderr, "[perf] hardware counters unavailable for this thread (perf_event_open errno %d, perf_event_paranoid %d); scheduler numbers only\n", e, pr); return; }
    if (fd >= 0) { hw_fd[k] = fd; hw_idx[k] = hw_nopen++; } else if (k < 3) fprintf(stderr, "[perf] counter %s not supported (errno %d)\n", hw_nm[k], errno);
  }
  ioctl(hw_fd[0], PERF_EVENT_IOC_RESET, PERF_IOC_FLAG_GROUP); ioctl(hw_fd[0], PERF_EVENT_IOC_ENABLE, PERF_IOC_FLAG_GROUP);
}
extern void aot_heat_dump(void); extern void aot_imp_top_report(void); extern uint64_t aot_imp_total(void); extern void aot_cpu_counters(uint64_t o[3]);
static void hw_report(void) {
  static uint64_t p_fr; static uint64_t p_wall, p_run, p_wait, p_slices, p_en, p_ru, p_hw[6]; static struct rusage p_ru_s; static int base;
  if (!hw_init_done) hw_init();
  if ((int)syscall(SYS_gettid) != hw_tid) return;   /* only the thread that made the first proxy call (the game thread) */
  struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); uint64_t wall = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
  uint64_t run = 0, wait = 0, slices = 0; FILE *f = fopen("/proc/thread-self/schedstat", "r"); if (f) { if (fscanf(f, "%llu %llu %llu", (unsigned long long *)&run, (unsigned long long *)&wait, (unsigned long long *)&slices) != 3) run = wait = slices = 0; fclose(f); }
  struct rusage ru; getrusage(RUSAGE_THREAD, &ru);
  uint64_t hv[6] = { 0 }, en = 0, rn = 0; if (hw_fd[0] >= 0) { uint64_t buf[3 + 6]; if (read(hw_fd[0], buf, sizeof buf) > 24) { en = buf[1]; rn = buf[2]; for (int k = 0; k < 6; k++) if (hw_fd[k] >= 0) hv[k] = buf[3 + hw_idx[k]]; } }
  if (!base) { base = 1; p_wall = wall; p_run = run; p_wait = wait; p_slices = slices; p_ru_s = ru; p_en = en; p_ru = rn; memcpy(p_hw, hv, sizeof hv); return; }
  double w = (double)(wall - p_wall) / 1e6, r = (double)(run - p_run) / 1e6, q = (double)(wait - p_wait) / 1e6, b = w - r - q; if (b < 0) b = 0;
  double us = (double)(ru.ru_utime.tv_sec - p_ru_s.ru_utime.tv_sec) * 1e3 + (double)(ru.ru_utime.tv_usec - p_ru_s.ru_utime.tv_usec) / 1e3, sy = (double)(ru.ru_stime.tv_sec - p_ru_s.ru_stime.tv_sec) * 1e3 + (double)(ru.ru_stime.tv_usec - p_ru_s.ru_stime.tv_usec) / 1e3;
  unsigned cpu_u = 0; syscall(SYS_getcpu, &cpu_u, 0, 0); int cpu = (int)cpu_u; long khz = 0; char path[96]; snprintf(path, sizeof path, "/sys/devices/system/cpu/cpu%d/cpufreq/scaling_cur_freq", cpu); f = fopen(path, "r"); if (f) { if (fscanf(f, "%ld", &khz) != 1) khz = 0; fclose(f); }
  fprintf(stderr, "[perf]   game thread tid %d (cpu%d %ld MHz now): wall %.0f ms = on-cpu %.0f (user %.0f, sys %.0f) + waiting-for-a-cpu %.0f + blocked/sleeping %.0f | ctx-switches voluntary %ld involuntary %ld, %llu slices, minor faults %ld\n",
          hw_tid, cpu, khz / 1000, w, r, us, sy, q, b, ru.ru_nvcsw - p_ru_s.ru_nvcsw, ru.ru_nivcsw - p_ru_s.ru_nivcsw, (unsigned long long)(slices - p_slices), ru.ru_minflt - p_ru_s.ru_minflt);
  if (hw_fd[0] >= 0) {
    uint64_t de = en - p_en, dr = rn - p_ru; double sc = dr ? (double)de / (double)dr : 0; uint64_t d[6]; for (int k = 0; k < 6; k++) d[k] = (uint64_t)((double)(hv[k] - p_hw[k]) * sc);
    if (!dr) fprintf(stderr, "[perf]   hw counters: group was not scheduled on the PMU this second\n");
    else { double ki = (double)d[1] / 1000.0;
      fprintf(stderr, "[perf]   hw: IPC %.2f, %.2f GHz | per 1000 instr: branch-miss %.2f", d[0] ? (double)d[1] / (double)d[0] : 0.0, r > 0 ? (double)d[0] / (r * 1e6) : 0.0, ki > 0 ? (double)d[2] / ki : 0.0);
      for (int k = 3; k < 6; k++) if (hw_fd[k] >= 0) fprintf(stderr, ", %s %.2f", hw_nm[k], ki > 0 ? (double)d[k] / ki : 0.0);
      fprintf(stderr, " (counted %.0f%% of the time)\n", 100.0 * (double)dr / (double)(de ? de : 1)); }
  }
  { static uint64_t pc3[3]; uint64_t c3[3]; aot_cpu_counters(c3); double dins = (double)(c3[0] - pc3[0]), fr = (double)(aot_frames - p_fr); p_fr = aot_frames;
    static int i3; if (!i3) { i3 = 1; dins = 0; }
    if (dins > 0) fprintf(stderr, "[perf]   guest: %.1f M x86 instr/s (%.2f M per frame), %.2f CPU cycles per x86 instr at %ld MHz | slow-path dispatches %llu/s, return-stack mismatches %llu/s, imports %llu/s\n",
      dins / 1e6, fr > 0 ? dins / fr / 1e6 : 0.0, khz > 0 ? (double)khz * 1e3 * (r / 1e3) / dins : 0.0, khz / 1000, (unsigned long long)(c3[1] - pc3[1]), (unsigned long long)(c3[2] - pc3[2]), (unsigned long long)aot_imp_total());
    memcpy(pc3, c3, sizeof c3); }
  aot_imp_top_report();
  { static int hn; if (++hn % 20 == 0) aot_heat_dump(); }
  p_wall = wall; p_run = run; p_wait = wait; p_slices = slices; p_ru_s = ru; p_en = en; p_ru = rn; memcpy(p_hw, hv, sizeof hv);
}
static uint64_t pf_proxy_ticks, pf_calls, pf_if_calls[64], pf_if_ticks[64];
static void pf_report(void) {
  static uint64_t last_ns, last_g, last_p, last_c, last_f, last_s, last_sn; static int started;
  uint64_t now = px_now_ns();
  if (!started) { started = 1; last_ns = now; last_g = aot_perf_guest; last_p = pf_proxy_ticks; last_c = pf_calls; last_f = aot_frames; last_s = aot_perf_shim; last_sn = aot_perf_shim_n; return; }
  if (now - last_ns < 1000000000ull) return;
  double to_ms = 1000.0 / (double)aot_perf_hz(), win = (double)(now - last_ns) / 1e6;
  uint64_t dg = aot_perf_guest - last_g, dp = pf_proxy_ticks - last_p, dc = pf_calls - last_c, df = aot_frames - last_f;
  double gms = (double)dg * to_ms, pms = (double)dp * to_ms, n = df ? (double)df : 1.0;
  fprintf(stderr, "[perf] %.0f ms, %llu frames (%.1f fps) | translated code %.2f ms/frame (%.0f%% of wall, D3D inside)"
                  " | D3D proxy %.2f ms/frame, %llu calls (%.0f ns/call)\n",
          win, (unsigned long long)df, 1000.0 * (double)df / win, gms / n, win > 0 ? gms / win * 100.0 : 0.0,
          pms / n, (unsigned long long)dc, dc ? pms * 1e6 / (double)dc : 0.0);
  { uint64_t ds = aot_perf_shim - last_s, dn = aot_perf_shim_n - last_sn; last_s = aot_perf_shim; last_sn = aot_perf_shim_n;
    fprintf(stderr, "[perf]   asm-served imports (all shims incl. D3D): %.2f ms/frame, %llu calls\n", (double)ds * to_ms / n, (unsigned long long)dn); }
  int top[3] = { -1, -1, -1 };
  for (int i = 0; i < 64; i++) {
    uint64_t t = pf_if_ticks[i]; if (!t) continue;
    if (top[0] < 0 || t > pf_if_ticks[top[0]]) { top[2] = top[1]; top[1] = top[0]; top[0] = i; }
    else if (top[1] < 0 || t > pf_if_ticks[top[1]]) { top[2] = top[1]; top[1] = i; }
    else if (top[2] < 0 || t > pf_if_ticks[top[2]]) top[2] = i;
  }
  if (top[0] >= 0) {
    fprintf(stderr, "[perf]   hottest interfaces:");
    for (int k = 0; k < 3; k++) { int i = top[k]; if (i < 0) continue;
      fprintf(stderr, " %s %.2f ms %llu calls;", PIS[i].name, (double)pf_if_ticks[i] * to_ms / n, (unsigned long long)pf_if_calls[i]); }
    fprintf(stderr, "\n");
  }
  hw_report();
  memset(pf_if_calls, 0, sizeof pf_if_calls); memset(pf_if_ticks, 0, sizeof pf_if_ticks);
  last_ns = now; last_g = aot_perf_guest; last_p = pf_proxy_ticks; last_c = pf_calls; last_f = aot_frames;
}
static uint64_t px_call_inner(CPU *c, const PI *pi, int slot);
/* overlay: cumulative nanoseconds in translated regions (k=2) and inside the D3D proxy (k=3) */
uint64_t aot_perf_ns(int k) {
  uint64_t t = k == 2 ? aot_perf_guest : k == 3 ? pf_proxy_ticks : 0, hz = aot_perf_hz();
  return (uint64_t)((double)t * 1e9 / (double)hz);
}
static int px_perf_on(void) {
  static int on = -1;
  if (on < 0) {
#ifdef AOT_RELEASE
    on = 0;
#else
    on = 1;
#endif
    const char *e = getenv("AOT_PERF_LOG");
    if (e && *e) on = (e[0] != '0');
    else { FILE *f = fopen("perf_log.txt", "r"); if (f) { int c_ = fgetc(f); on = (c_ == '1'); fclose(f); } }
  }
  return on;
}
static uint64_t px_call(CPU *c, const PI *pi, int slot) {   /* timed wrapper around every guest->D3D call */
  if (!px_perf_on()) return px_call_inner(c, pi, slot);
  uint64_t t0 = aot_perf_ticks();
  uint64_t r = px_call_inner(c, pi, slot);
  uint64_t dt = aot_perf_ticks() - t0;
  pf_proxy_ticks += dt; pf_calls++;
  int ti = (int)(pi - PIS); if (ti >= 0 && ti < 64) { pf_if_ticks[ti] += dt; pf_if_calls[ti]++; }
  if ((pf_calls & 255) == 0) pf_report();   /* the clock read inside costs about as much as a proxy call */
  return r;
}
#define E_NOTIMPL_ 0x80004001u
#define E_NOINTF_ 0x80004002u
#define MAGIC 0x50583130u
static uint32_t g_sv_gen = 1;
typedef struct { void *g, *h; size_t sz, cached_sz; uint32_t sub, type, cached_sub; void *spare, *clean; size_t spcap, gcap, clean_cap, clean_sz; uint32_t sv_gen, clean_sub; } Shadow;   /* sv_gen == g_sv_gen: the shadow still mirrors the host for its subresource */   /* spare: a retained low-memory block reused by the next Map (no allocator round trip per Map/Unmap) */
/* The guest-visible object is only {vtable, magic, id}; everything the host side relies on (host pointer, interface, map shadows) lives in host memory,
   so guest code that scribbles on a COM object (intrusive refcounts at +4/+8, ...) cannot corrupt it. */
typedef struct { void **vt; uint32_t magic, id; } GO;
typedef struct PX { uint32_t gaddr; void *host; const PI *pi; Shadow sh[4]; int qtype; } PX;   /* qtype: D3D10_QUERY + 1 for queries (0 = not a query) */
#define NPX (1 << 16)
static PX *pxs[NPX]; static uint32_t npx;
#define GN (1 << 17)
static PX *gt[GN];   /* guest address -> PX, kept host-side so guest writes to the object cannot break lookup */
static PX *px_of(uint32_t g) {
  if (!g) return NULL;
  for (unsigned i = (g >> 4) * 2654435761u >> 15 & (GN - 1), n = 0; n < GN && gt[i]; n++, i = (i + 1) & (GN - 1)) if (gt[i]->gaddr == g) return gt[i];
  return NULL;
}
static void gt_add(PX *x) { unsigned i = (x->gaddr >> 4) * 2654435761u >> 15 & (GN - 1); while (gt[i]) i = (i + 1) & (GN - 1); gt[i] = x; }
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static void **vts[64];
static void **px_vt(int ti) {
  pthread_mutex_lock(&mu);
  if (!vts[ti]) {
    const PI *pi = &PIS[ti]; uint32_t *v = aot_gcalloc(pi->nm + 64, 4); char nm[96];
    if (!v) { fprintf(stderr, "[dxvk] out of 32-bit guest memory building %s vtable\n", pi->name); pthread_mutex_unlock(&mu); return NULL; }
    for (int i = 0; i < pi->nm + 64; i++) {
      if (i < pi->nm) { snprintf(nm, sizeof nm, "%s::%s", pi->name, pi->m[i].name); uint64_t t = aot_register_thunk(pi->wf[i], nm); aot_thunk_set_pop(t, 4 * (pi->m[i].n + 1)); v[i] = (uint32_t)t; }
      else { snprintf(nm, sizeof nm, "%s::vtbl[%d] (not implemented)", pi->name, i); v[i] = (uint32_t)aot_register_thunk(NULL, nm); }
    }
    vts[ti] = (void **)v;
  }
  pthread_mutex_unlock(&mu); return vts[ti];
}
#define TN (1 << 15)
static struct { void *h; int ti; GO *px; } tab[TN];
static GO *wrap(void *h, int ti) {
  if (!h) return NULL;
  if (ti < 0 || ti >= NPI) { fprintf(stderr, "[dxvk] cannot wrap host object %p: interface not in proxy table\n", h); return NULL; }
  void **vt = px_vt(ti); if (!vt) return NULL; pthread_mutex_lock(&mu);
  unsigned i = (unsigned)((((uintptr_t)h >> 4) ^ (unsigned)ti * 0x9E37u)) & (TN - 1), tomb = TN;
  for (unsigned n = 0; n < TN; n++, i = (i + 1) & (TN - 1)) {
    if (tab[i].h == h && tab[i].ti == ti) { GO *p = tab[i].px; pthread_mutex_unlock(&mu); return p; }
    if (!tab[i].h) { if (tomb == TN) tomb = i; break; }
    if (tab[i].h == (void *)1 && tomb == TN) tomb = i;
  }
  GO *p = aot_gcalloc(1, sizeof *p); PX *x = calloc(1, sizeof *x);
  if (!p || !x || npx >= NPX) { pthread_mutex_unlock(&mu); fprintf(stderr, "[dxvk] out of memory while wrapping a host object\n"); return NULL; }
  x->gaddr = (uint32_t)(uintptr_t)p; x->host = h; x->pi = &PIS[ti]; p->vt = vt; p->magic = MAGIC; p->id = npx; pxs[npx++] = x; gt_add(x);
  if (tomb == TN) { pthread_mutex_unlock(&mu); fprintf(stderr, "[dxvk] proxy table full\n"); return NULL; }
  tab[tomb].h = h; tab[tomb].ti = ti; tab[tomb].px = p; pthread_mutex_unlock(&mu); return p;
}
static void unwrap_dead(PX *p) {
  pthread_mutex_lock(&mu);
  unsigned i = (unsigned)((((uintptr_t)p->host >> 4) ^ (unsigned)(p->pi - PIS) * 0x9E37u)) & (TN - 1);
  for (unsigned n = 0; n < TN && tab[i].h; n++, i = (i + 1) & (TN - 1)) if ((uint32_t)(uintptr_t)tab[i].px == p->gaddr) { tab[i].h = (void *)1; break; }
  for (int k = 0; k < 4; k++) { if (p->sh[k].spare) { aot_gfree(p->sh[k].spare); p->sh[k].spare = NULL; } if (p->sh[k].clean) { free(p->sh[k].clean); p->sh[k].clean = NULL; } }
  pthread_mutex_unlock(&mu);
}
static int ti_by_guid(const uint8_t *g) { for (int i = 0; i < NPI; i++) if (!memcmp(PIS[i].guid, g, 16)) return i; return -1; }
static int ti_by_name(const char *n) { for (int i = 0; i < NPI; i++) if (!strcmp(PIS[i].name, n)) return i; return -1; }
static int slot_by_name(const PI *pi, const char *n) { for (int i = 0; i < pi->nm; i++) if (!strcmp(pi->m[i].name, n)) return i; return -1; }
static void *hostof(uint32_t g) {
  if (!g) return NULL; PX *p = px_of(g);
  if (!p) { fprintf(stderr, "[dxvk] guest passed %#x that is not a DXVK proxy object\n", g); return NULL; }
  return p->host;
}
typedef uint64_t (*GF)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, float, float, float, float,
                       uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
static inline uint64_t hcall(void *o, int slot, uint64_t *iv, int ni, const float *fv) {   /* iv[0] is the object */
  (void)o;
  void **hvt = *(void ***)iv[0];
  if (__builtin_expect(!hvt, 0)) { fprintf(stderr, "[dxvk] host object %#llx has no vtable (slot %d)\n", (unsigned long long)iv[0], slot); return 0x80004005u; }
  GF f = (GF)hvt[slot];
  if (__builtin_expect(ni <= 8, 1)) {
    for (int i = ni; i < 8; i++) iv[i] = 0;
    return f(iv[0], iv[1], iv[2], iv[3], iv[4], iv[5], iv[6], iv[7], fv[0], fv[1], fv[2], fv[3], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
  }
  uint64_t a[24]; memcpy(a, iv, (size_t)ni * 8); if (ni < 24) memset(a + ni, 0, (size_t)(24 - ni) * 8);
  return f(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], fv[0], fv[1], fv[2], fv[3], a[8], a[9], a[10], a[11], a[12], a[13], a[14], a[15], a[16], a[17], a[18], a[19], a[20], a[21], a[22], a[23]);
}
/* ---- render thread -------------------------------------------------------------------------------------------------------------------------
   The game thread used to run every D3D10 call into DXVK itself, so DXVK's command recording sat on the same core as the game's own code.
   Draws, state binds and clears return nothing and take only values, objects and small arrays, so they are copied into a ring and replayed on a
   second thread in the same order while the game thread goes on running translated code. Anything else (Map/Unmap, Create*, Present, queries,
   Release, UpdateSubresource, ...) first waits until the ring is empty, so the order of everything DXVK sees is exactly the game's order, and
   DXVK's context is only ever entered by one thread at a time.
   Off with AOT_RENDER_THREAD=0 or the word 0/off in a file render_thread.txt in the game folder. */
typedef struct { void *host; int slot, ni; uint64_t iv[12]; float fv[4]; uint8_t blob[1536]; } RCmd;
#define RQN 1024
static RCmd rq[RQN];
static uint32_t rq_h, rq_t;                 /* producer / consumer positions (free-running) */
static int rt_state = -1, rt_sleep;         /* rt_state: -1 undecided, 0 off, 1 running */
static pthread_mutex_t rt_mu = PTHREAD_MUTEX_INITIALIZER, rt_pmu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t rt_cv = PTHREAD_COND_INITIALIZER;
static const struct { const char *n; int a, sz, cnt; } RSP[] = {   /* guest pointers that must be copied: iv index, bytes (per element), iv index of the count (0 = one) */
  { "OMSetBlendState", 2, 16, 0 }, { "RSSetViewports", 2, 24, 1 }, { "RSSetScissorRects", 2, 16, 1 }, { "ClearRenderTargetView", 2, 16, 0 },
  { "CopySubresourceRegion", 8, 24, 0 }, { "IASetVertexBuffers", 4, 4, 2 }, { "IASetVertexBuffers", 5, 4, 2 },
};
static int rt_deferrable(const PI *pi, const PM *m) {   /* the methods whose effect does not depend on anything the guest does after the call returns */
  static const char *const ok[] = { "VSSetConstantBuffers", "PSSetConstantBuffers", "GSSetConstantBuffers", "VSSetShaderResources", "PSSetShaderResources", "GSSetShaderResources",
    "VSSetSamplers", "PSSetSamplers", "GSSetSamplers", "VSSetShader", "PSSetShader", "GSSetShader", "DrawIndexed", "Draw", "DrawIndexedInstanced", "DrawInstanced", "DrawAuto",
    "IASetInputLayout", "IASetVertexBuffers", "IASetIndexBuffer", "IASetPrimitiveTopology", "OMSetRenderTargets", "OMSetBlendState", "OMSetDepthStencilState",
    "RSSetState", "RSSetViewports", "RSSetScissorRects", "ClearRenderTargetView", "ClearDepthStencilView", "CopyResource", "CopySubresourceRegion", "SetPredication", "GenerateMips" };
  if (m->ret || strncmp(pi->name, "ID3D10Device", 12)) return 0;
  for (unsigned i = 0; i < sizeof ok / sizeof ok[0]; i++) if (!strcmp(m->name, ok[i])) return 1;
  return 0;
}
static void *rt_main(void *arg) {
  (void)arg; pthread_setname_np(pthread_self(), "aot-render");
  for (;;) {
    uint32_t t = rq_t;
    if (__atomic_load_n(&rq_h, __ATOMIC_ACQUIRE) == t) {
      uint64_t t0 = px_now_ns(); int i = 0;   /* stay awake ~300 us: a thread that sleeps and wakes every few microseconds is clocked down by the scheduler and answers slowly */
      while (__atomic_load_n(&rq_h, __ATOMIC_ACQUIRE) == t) { __asm__ volatile("yield"); if ((++i & 255) == 0 && px_now_ns() - t0 > 300000) break; }
      if (__atomic_load_n(&rq_h, __ATOMIC_ACQUIRE) == t) {
        pthread_mutex_lock(&rt_mu); __atomic_store_n(&rt_sleep, 1, __ATOMIC_SEQ_CST);
        while (__atomic_load_n(&rq_h, __ATOMIC_SEQ_CST) == t) pthread_cond_wait(&rt_cv, &rt_mu);
        __atomic_store_n(&rt_sleep, 0, __ATOMIC_SEQ_CST); pthread_mutex_unlock(&rt_mu);
      }
      continue;
    }
    RCmd *c = &rq[t % RQN]; hcall(c->host, c->slot, c->iv, c->ni, c->fv);
    __atomic_store_n(&rq_t, t + 1, __ATOMIC_RELEASE);
  }
  return NULL;
}
static int rt_enabled(void) {
  if (rt_state >= 0) return rt_state;
  int on = 0; const char *e = getenv("AOT_RENDER_THREAD");   /* off by default: measured, D3D is ~2% of a gameplay frame, so a second thread has nothing to take over */
  if (e && *e) on = !(e[0] == '0' || !strcmp(e, "off"));
  else { FILE *f = fopen("render_thread.txt", "r"); if (f) { char b[16] = ""; if (fgets(b, sizeof b, f)) on = (b[0] == '1' || !strncmp(b, "on", 2)); fclose(f); } }
  if (on) { pthread_t th; pthread_attr_t at; pthread_attr_init(&at); pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&th, &at, rt_main, NULL) != 0) on = 0; pthread_attr_destroy(&at); }
  fprintf(stderr, "[gfx] render thread: %s\n", on ? "on (D3D draws, binds and clears are replayed on a second thread)" : "off");
  rt_state = on; return on;
}
static uint32_t rt_since, rt_nd, rt_ncmd; static int rt_inline, rt_thrash;
static void rt_drain(void) {
  if (__atomic_load_n(&rq_t, __ATOMIC_ACQUIRE) == __atomic_load_n(&rq_h, __ATOMIC_ACQUIRE)) return;
  int i = 0;
  while (__atomic_load_n(&rq_t, __ATOMIC_ACQUIRE) != __atomic_load_n(&rq_h, __ATOMIC_ACQUIRE)) { if (++i < 2000) __asm__ volatile("yield"); else usleep(50); }
  /* If the game forces a wait after only a few queued calls, the hand-off costs more than the overlap gains. */
  rt_nd++; rt_ncmd += rt_since; rt_since = 0;
  if (rt_nd >= 400) { uint32_t avg = rt_ncmd / rt_nd; rt_nd = rt_ncmd = 0;
    if (avg < 10) {
      if (++rt_thrash >= 3) { rt_state = 0; fprintf(stderr, "[gfx] render thread: avg %u calls/wait repeatedly, disabling render thread to avoid stalls\n", avg); }
      else { rt_inline = 40000; fprintf(stderr, "[gfx] render thread: only %u calls per forced wait, running D3D inline for a while\n", avg); }
    } else rt_thrash = 0;
  }
}
/* Copy one deferrable call into the ring. Returns 0 when it cannot be (too large): the caller then drains and runs it directly. */
static int rt_push(const PM *m, void *host, int slot, const uint64_t *iv, int ni, const float *fv, const uint8_t *ar, size_t ap) {
  if (ni > 12 || ap > sizeof(((RCmd *)0)->blob)) return 0;
  pthread_mutex_lock(&rt_pmu);
  uint32_t h = rq_h;
  while (h - __atomic_load_n(&rq_t, __ATOMIC_ACQUIRE) >= RQN) sched_yield();   /* ring full: the render thread is behind */
  RCmd *c = &rq[h % RQN]; c->host = host; c->slot = slot; c->ni = ni; memcpy(c->fv, fv, sizeof c->fv);
  size_t used = ap; if (ap) memcpy(c->blob, ar, ap);
  for (int j = 0; j < ni; j++) c->iv[j] = iv[j];
  for (int j = 1; j < ni; j++) if (ap && iv[j] >= (uint64_t)(uintptr_t)ar && iv[j] < (uint64_t)(uintptr_t)ar + ap) c->iv[j] = (uint64_t)(uintptr_t)c->blob + (iv[j] - (uint64_t)(uintptr_t)ar);   /* marshalling arena -> the copy */
  for (unsigned k = 0; k < sizeof RSP / sizeof RSP[0]; k++) {
    if (strcmp(m->name, RSP[k].n) || RSP[k].a >= ni || !iv[RSP[k].a]) continue;
    size_t n = (size_t)RSP[k].sz * (RSP[k].cnt ? iv[RSP[k].cnt] : 1u); n = (n + 15) & ~(size_t)15;
    if (!n || used + n > sizeof c->blob) { pthread_mutex_unlock(&rt_pmu); return 0; }
    memcpy(c->blob + used, (const void *)(uintptr_t)iv[RSP[k].a], n); c->iv[RSP[k].a] = (uint64_t)(uintptr_t)(c->blob + used); used += n;
  }
  rt_since++; __atomic_store_n(&rq_h, h + 1, __ATOMIC_RELEASE);
  __atomic_thread_fence(__ATOMIC_SEQ_CST);
  if (__atomic_load_n(&rt_sleep, __ATOMIC_SEQ_CST)) { pthread_mutex_lock(&rt_mu); pthread_cond_signal(&rt_cv); pthread_mutex_unlock(&rt_mu); }
  pthread_mutex_unlock(&rt_pmu); return 1;
}
static void conv_scd_in(const uint8_t *g, uint8_t *h) { memset(h, 0, 72); memcpy(h, g, 44); uint64_t w = LD(uint32_t, g + 44); memcpy(h + 48, &w, 8); memcpy(h + 56, g + 48, 4); memcpy(h + 60, g + 52, 4); memcpy(h + 64, g + 56, 4); }
static void conv_wstr(uint8_t *g, const uint8_t *h, int n) { for (int i = 0; i < n; i++) ST(uint16_t, g + 2 * i, LD(uint32_t, h + 4 * i)); }
static uint32_t sat(uint64_t v) { return v > 0x7fffffffu ? 0x7fffffffu : (uint32_t)v; }
typedef struct { uint8_t kind; uint8_t ti; uint32_t g; void *tmp; uint32_t n, sub, type; } Post;
/* Shadow-copy traffic, so the cost of Map/Unmap is a number instead of a guess. */
static uint64_t m_up, m_down; static uint32_t m_n; static int m_logged;
static uint64_t px_ms(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec * 1000u + (uint64_t)t.tv_nsec / 1000000u; }
static void m_report(void) {
  static uint64_t t0; uint64_t t = px_ms();
  if (!t0) { t0 = t; return; }
  if (t - t0 < 1000) return;
  fprintf(stderr, "[dxvk] maps/s=%u  up=%.1f MB/s  down=%.1f MB/s\n", (unsigned)(m_n * 1000u / (uint32_t)(t - t0)),
          (double)m_up / 1048576.0 * 1000.0 / (double)(t - t0), (double)m_down / 1048576.0 * 1000.0 / (double)(t - t0));
  t0 = t; m_n = 0; m_up = m_down = 0;
}
enum {
  MF_MAP = 1 << 0, MF_UNMAP = 1 << 1, MF_RO = 1 << 2, MF_DST_INV = 1 << 3,
  MF_CREATE_BUF = 1 << 4, MF_CREATE_Q = 1 << 5, MF_GETDATA = 1 << 6, MF_PRESENT = 1 << 7, MF_RELEASE = 1 << 8, MF_FASTVOID = 1 << 9
};
static uint16_t px_mflags[64][256];
static uint16_t px_compute_mf(const PM *m) {
  uint16_t f = 0; const char *nm = m->name;
  if (nm[0] == 'M' && !strcmp(nm, "Map")) f |= MF_MAP;
  else if (nm[0] == 'U' && !strcmp(nm, "Unmap")) f |= MF_UNMAP;
  else if (!strcmp(nm, "AddRef") || !strcmp(nm, "QueryInterface") || !strcmp(nm, "GetDesc") || !strcmp(nm, "GetType") || !strcmp(nm, "GetDevice")) f |= MF_RO;
  else if (!strcmp(nm, "Release")) f |= MF_RO | MF_RELEASE;
  if ((nm[0] == 'U' && !strcmp(nm, "UpdateSubresource")) || (nm[0] == 'C' && !strncmp(nm, "Copy", 4)) || (nm[0] == 'R' && !strcmp(nm, "ResolveSubresource"))) f |= MF_DST_INV;
  if (nm[0] == 'C' && !strcmp(nm, "CreateBuffer")) f |= MF_CREATE_BUF;
  if (nm[0] == 'C' && (!strcmp(nm, "CreateQuery") || !strcmp(nm, "CreatePredicate"))) f |= MF_CREATE_Q;
  if (nm[0] == 'G' && !strcmp(nm, "GetData") && m->n >= 3) f |= MF_GETDATA;
  if (nm[0] == 'P' && !strcmp(nm, "Present") && m->n >= 1) f |= MF_PRESENT;
  if (!m->ret && !f && m->n <= 7) {
    int ok_fv = 1;
    for (int i = 0; i < m->n; i++) { char k = m->k[i]; if (k != 'u' && k != 'v' && k != 'o' && k != 'f') { ok_fv = 0; break; } }
    if (ok_fv) f |= MF_FASTVOID;
  }
  return f;
}
static inline int px_chunk_eq64(const uint8_t *a, const uint8_t *b) {
#ifdef __aarch64__
  uint64x2_t d0 = veorq_u64(vld1q_u64((const uint64_t *)a), vld1q_u64((const uint64_t *)b));
  uint64x2_t d1 = veorq_u64(vld1q_u64((const uint64_t *)(a + 16)), vld1q_u64((const uint64_t *)(b + 16)));
  uint64x2_t d2 = veorq_u64(vld1q_u64((const uint64_t *)(a + 32)), vld1q_u64((const uint64_t *)(b + 32)));
  uint64x2_t d3 = veorq_u64(vld1q_u64((const uint64_t *)(a + 48)), vld1q_u64((const uint64_t *)(b + 48)));
  uint64x2_t u = vorrq_u64(vorrq_u64(d0, d1), vorrq_u64(d2, d3));
  return (vgetq_lane_u64(u, 0) | vgetq_lane_u64(u, 1)) == 0;
#else
  return memcmp(a, b, 64) == 0;
#endif
}
static size_t px_flush_dirty(uint8_t *dst_wc, uint8_t *clean, const uint8_t *src, size_t sz) {
  size_t written = 0, i = 0;
  while (i + 64 <= sz) {
    if (px_chunk_eq64(src + i, clean + i)) { i += 64; continue; }
    size_t st = i; i += 64;
    while (i + 64 <= sz && !px_chunk_eq64(src + i, clean + i)) i += 64;
    size_t len = i - st;
    memcpy(dst_wc + st, src + st, len);
    memcpy(clean + st, src + st, len);
    written += len;
  }
  if (i < sz) {
    size_t rem = sz - i;
    if (memcmp(src + i, clean + i, rem) != 0) {
      memcpy(dst_wc + i, src + i, rem);
      memcpy(clean + i, src + i, rem);
      written += rem;
    }
  }
  return written;
}
static uint64_t px_call_inner(CPU *c, const PI *pi, int slot) {
  /* IDXGIOutput::GetDisplayModeList (slot 8) and FindClosestMatchingMode (slot 9) are answered here instead of
     being forwarded. The Vulkan surface reports only its own size, so the in-game resolution setting had exactly
     one choice; advertising a normal mode list lets a lower resolution be picked, and DXVK scales that backbuffer
     up to the surface when presenting. Any other slot still goes to the real DXGI. */
  if (pi == &PIS[6] && (slot == 8 || slot == 9)) {
    static uint16_t dm[12][2] = { { 640, 480 }, { 800, 600 }, { 1024, 768 }, { 1152, 864 }, { 1280, 720 }, { 1280, 800 }, { 1366, 768 }, { 1600, 900 }, { 1920, 1080 }, { 2560, 1440 } };
    static int dn = 10, dnat;
#ifdef __ANDROID__
    if (!dnat) {   /* also offer the phone's own resolution, so the game can render at the screen's real shape instead of a 16:9 frame that gets stretched */
      dnat = 1; void *w_ = aot_present_window();
      if (w_) { int a = ANativeWindow_getWidth(w_), b = ANativeWindow_getHeight(w_); uint16_t W_ = (uint16_t)(a > b ? a : b), H_ = (uint16_t)(a > b ? b : a); int have = 0;
        for (int i = 0; i < dn; i++) if (dm[i][0] == W_ && dm[i][1] == H_) have = 1;
        if (!have && W_ >= 640 && H_ >= 480 && dn < 12) { dm[dn][0] = W_; dm[dn][1] = H_; dn++; } }
    }
#endif
    if (slot == 9) {   /* FindClosestMatchingMode(want, *got, unused): echo the requested mode, so a size that is not the surface's is still accepted */
      const uint8_t *want = (const uint8_t *)(uintptr_t)A(1); uint8_t *got = (uint8_t *)(uintptr_t)A(2);
      if (want && got) { memcpy(got, want, 28); if (!LD(uint32_t, got + 8)) { ST(uint32_t, got + 8, 60); ST(uint32_t, got + 12, 1); } }
      return 0;
    }
    uint32_t fmt = A(1), *cnt = (uint32_t *)(uintptr_t)A(3), out = A(4);
    if (!cnt) return 0x80070057u;   /* E_INVALIDARG */
    if (fmt != 28 && fmt != 87 && fmt != 24 && fmt != 10) { *cnt = 0; return 0; }   /* only 32-bit RGB scanout formats */
    uint32_t n = (uint32_t)dn;
    if (!out) { *cnt = n; return 0; }
    uint32_t k = *cnt < n ? *cnt : n;
    for (uint32_t i = 0; i < k; i++) {   /* DXGI_MODE_DESC: 28 bytes */
      uint8_t *e = (uint8_t *)(uintptr_t)(out + 28 * i);
      ST(uint32_t, e, dm[i][0]); ST(uint32_t, e + 4, dm[i][1]);
      ST(uint32_t, e + 8, 60); ST(uint32_t, e + 12, 1);   /* RefreshRate 60/1 */
      ST(uint32_t, e + 16, fmt); ST(uint32_t, e + 20, 0); ST(uint32_t, e + 24, 0);
    }
    *cnt = k;
    return k < n ? 0x887A0003u : 0;   /* DXGI_ERROR_MORE_DATA when the buffer was too small */
  }
  static int ntr; PX *o = px_of(A(0));
  if (slot < 0 || slot >= pi->nm) { fprintf(stderr, "[dxvk] %s: bad slot %d (table has %d)\n", pi->name, slot, pi->nm); return E_NOTIMPL_; }
  const PM *m = &pi->m[slot];
  static uint8_t seen[64][256]; int ti_ = (int)(pi - PIS);
  int first = __builtin_expect(ti_ < 64 && slot < 256 && !seen[ti_][slot], 0);
  if (__builtin_expect(first || ntr < 20, 0)) {
    if (first) { seen[ti_][slot] = 1; px_mflags[ti_][slot] = px_compute_mf(m); }
    ntr++; fprintf(stderr, "[dxvk] #%d %s::%s this=%#x host=%p\n", ntr, pi->name, m->name, (unsigned)A(0), o ? o->host : NULL);
  }
  uint16_t mf = (ti_ >= 0 && ti_ < 64 && slot < 256) ? px_mflags[ti_][slot] : px_compute_mf(m);
  if (__builtin_expect(!o, 0)) { const uint32_t *w = (const uint32_t *)(uintptr_t)A(0); fprintf(stderr, "[dxvk] %s::%s called on a non-proxy object %#x [%#x %#x %#x %#x]\n", pi->name, m->name, (unsigned)A(0), w?w[0]:0, w?w[1]:0, w?w[2]:0, w?w[3]:0); return E_NOTIMPL_; }
  if (rt_inline > 0) rt_inline--;
  int dk = rt_enabled() && !rt_inline && rt_deferrable(pi, m);
  if (!dk) rt_drain();   /* everything that is not replayed on the render thread first lets the queued calls finish: DXVK sees the game's own order, one thread at a time */
  if (__builtin_expect((mf & MF_FASTVOID) && !dk, 1)) {
    for (int i = 0; i < 4; i++) o->sh[i].sv_gen = 0;
    uint64_t iv[8]; float fv[4] = { 0 }; int ni = 0, nf = 0;
    iv[ni++] = (uint64_t)(uintptr_t)o->host;
    for (int i = 0; i < m->n; i++) {
      uint32_t v = A(i + 1); char k = m->k[i];
      if (k == 'o') iv[ni++] = (uint64_t)(uintptr_t)hostof(v);
      else if (k == 'f') memcpy(&fv[nf++], &v, 4);
      else iv[ni++] = v;
    }
    hcall(o->host, slot, iv, ni, fv);
    return 0;
  }
  uint8_t ar[1024]; size_t ap = 0; uint64_t iv[32]; float fv[4] = { 0 }; int ni = 0, nf = 0, np = 0; void *ot[8]; int nt = 0; Post post[8];
  /* Anything other than Map/Unmap/non-mutating COM calls may make the host contents differ from the shadow. */
  if (!(mf & (MF_MAP | MF_UNMAP | MF_RO)))
    for (int i = 0; i < 4; i++) o->sh[i].sv_gen = 0;
  if (mf & MF_DST_INV) {
    PX *dst_px = A(1) ? px_of(A(1)) : NULL;
    if (dst_px) for (int i = 0; i < 4; i++) dst_px->sh[i].sv_gen = 0;
  }
#define ALLOC(sz) ({ size_t _s = ((sz) + 15) & ~15u; if (__builtin_expect(ap + _s > sizeof ar, 0)) { fprintf(stderr, "[dxvk] %s::%s: argument too large for marshalling arena\n", pi->name, m->name); return E_NOTIMPL_; } void *_p = ar + ap; ap += _s; memset(_p, 0, _s); _p; })
  if (mf & MF_UNMAP) {   /* flush a low-memory shadow back into the host mapping */
    uint32_t sub = m->n ? A(1) : 0;
    for (int i = 0; i < 4; i++) if (o->sh[i].g && o->sh[i].sub == sub) { Shadow *s = &o->sh[i];
      if (s->type == 1) {
        /* READ maps wrote nothing back */
      } else if (s->type == 4) {
        memcpy(s->h, s->g, s->sz); m_down += s->sz;
        if (s->clean && s->clean_cap >= s->sz) { memcpy(s->clean, s->g, s->sz); s->clean_sz = s->sz; s->clean_sub = s->sub; }
      } else if (s->clean && s->clean_sz == s->sz && s->clean_sub == s->sub && s->sv_gen == g_sv_gen) {
        m_down += px_flush_dirty((uint8_t *)s->h, (uint8_t *)s->clean, (const uint8_t *)s->g, s->sz);
      } else {
        if (s->sz <= (4u << 20)) {
          if (!s->clean || s->clean_cap < s->sz) { free(s->clean); s->clean = malloc(s->sz); s->clean_cap = s->clean ? s->sz : 0; }
          if (s->clean) { memcpy(s->clean, s->g, s->sz); s->clean_sz = s->sz; s->clean_sub = s->sub; }
        }
        memcpy(s->h, s->g, s->sz); m_down += s->sz;
      }
      if (!s->spare && s->gcap <= (4u << 20)) { s->spare = s->g; s->spcap = s->gcap; } else { aot_gfree(s->g); s->sv_gen = 0; } s->g = NULL; m_n++; m_report(); break; }
  }
  if ((mf & MF_CREATE_BUF) && A(1) && LD(uint32_t, A(1)) == 0) {
    /* The game asks for a zero-size buffer (a shader without constant buffers); native D3D10 drivers tolerated this, DXVK rejects it. Give it the smallest valid buffer instead of a NULL the game does not check. */
    static int warned; if (!warned++) fprintf(stderr, "[dxvk] CreateBuffer with ByteWidth 0 (usage=%u bind=%#x): substituting a 16-byte buffer\n", LD(uint32_t, A(1) + 4), LD(uint32_t, A(1) + 8));
    ST(uint32_t, A(1), 16);
  }
  int new_qtype = 0; if ((mf & MF_CREATE_Q) && A(1)) new_qtype = (int)LD(uint32_t, A(1)) + 1;
  iv[ni++] = (uint64_t)(uintptr_t)o->host;
  for (int i = 0; i < m->n; i++) {
    uint32_t v = A(i + 1); char k = m->k[i];
    switch (k) {
    case 'u': case 'v': iv[ni++] = v; break;
    case 'f': memcpy(&fv[nf++], &v, 4); break;
    case 'o': iv[ni++] = (uint64_t)(uintptr_t)hostof(v); break;
    case 'O': if (!v) { iv[ni++] = 0; break; } ot[nt] = NULL; iv[ni++] = (uint64_t)(uintptr_t)&ot[nt]; post[np++] = (Post){ 'O', m->ty[i], v, &ot[nt], 0, 0, 0 }; nt++; break;
    case 'R': { if (!v) { iv[ni++] = 0; break; } ot[nt] = NULL; iv[ni++] = (uint64_t)(uintptr_t)&ot[nt]; post[np++] = (Post){ 'R', 0, v, &ot[nt], A(m->ci[i] + 1), 0, 0 }; nt++; break; }
    case 'A': { uint32_t n = m->ci[i] == 255 ? 0 : A(m->ci[i] + 1); if (!v || !n) { iv[ni++] = 0; break; } uint64_t *h = ALLOC(n * 8); for (uint32_t j = 0; j < n; j++) h[j] = (uint64_t)(uintptr_t)hostof(LD(uint32_t, v + 4 * j)); iv[ni++] = (uint64_t)(uintptr_t)h; break; }
    case 'B': { uint32_t n = A(m->ci[i] + 1); if (!v || !n) { iv[ni++] = 0; break; } void *h = ALLOC(n * 8); iv[ni++] = (uint64_t)(uintptr_t)h; post[np++] = (Post){ 'B', m->ty[i], v, h, n, 0, 0 }; break; }
    case 'd': { uint32_t n = 1; const char *mn = m->name; uint32_t d = A(1);
      if (!strcmp(mn, "CreateTexture1D")) n = LD(uint32_t, d + 4) * LD(uint32_t, d + 8); else if (!strcmp(mn, "CreateTexture2D")) n = LD(uint32_t, d + 8) * LD(uint32_t, d + 12); else if (!strcmp(mn, "CreateTexture3D")) n = LD(uint32_t, d + 12);
      if (!v) { iv[ni++] = 0; break; } uint8_t *h = ALLOC(n * 16); for (uint32_t j = 0; j < n; j++) { uint64_t p = LD(uint32_t, v + 12 * j); memcpy(h + 16 * j, &p, 8); memcpy(h + 16 * j + 8, (void *)(uintptr_t)(v + 12 * j + 4), 8); } iv[ni++] = (uint64_t)(uintptr_t)h; break; }
    case 'e': { uint32_t n = A(m->ci[i] + 1); if (!v) { iv[ni++] = 0; break; } uint8_t *h = ALLOC(n * 32); for (uint32_t j = 0; j < n; j++) { uint64_t p = LD(uint32_t, v + 28 * j); memcpy(h + 32 * j, &p, 8); memcpy(h + 32 * j + 8, (void *)(uintptr_t)(v + 28 * j + 4), 24); } iv[ni++] = (uint64_t)(uintptr_t)h; break; }
    case 's': { uint32_t n = A(m->ci[i] + 1); if (!v) { iv[ni++] = 0; break; } uint8_t *h = ALLOC(n * 16); for (uint32_t j = 0; j < n; j++) { uint64_t p = LD(uint32_t, v + 12 * j); memcpy(h + 16 * j, &p, 8); memcpy(h + 16 * j + 8, (void *)(uintptr_t)(v + 12 * j + 4), 8); } iv[ni++] = (uint64_t)(uintptr_t)h; break; }
    case 'c': { if (!v) { iv[ni++] = 0; break; } uint8_t *h = ALLOC(72); conv_scd_in((const uint8_t *)(uintptr_t)v, h); iv[ni++] = (uint64_t)(uintptr_t)h; break; }
    case 'C': case 'a': case 'b': case 'w': { if (!v) { iv[ni++] = 0; break; } void *h = ALLOC(640); iv[ni++] = (uint64_t)(uintptr_t)h; post[np++] = (Post){ k, 0, v, h, 0, 0, 0 }; break; }
    case 'M': case 'T': case 'U': { if (!v) { iv[ni++] = 0; break; } void *h = ALLOC(32); iv[ni++] = (uint64_t)(uintptr_t)h; post[np++] = (Post){ k, 0, v, h, 0, k == 'M' ? 0 : A(1), A(k == 'M' ? 1 : 2) }; break; }
    default: fprintf(stderr, "[dxvk] %s::%s is not supported by the 32->64 proxy\n", pi->name, m->name); return m->ret ? E_NOTIMPL_ : 0;
    }
  }
  int is_gd = (mf & MF_GETDATA) && ni >= 4;
  if (is_gd) iv[3] &= ~1ull;   /* D3D10_ASYNC_GETDATA_DONOTFLUSH: native drivers still make progress on their own, DXVK only submits work on a flush, so the game polls forever */
  int is_present = (mf & MF_PRESENT) && ni >= 2;
  if (is_present) iv[1] = 0;   /* no vsync wait: SyncInterval 0 (the game asks for 1, which makes every frame a multiple of the refresh period) */
  uint64_t pt0 = is_present ? px_now_ns() : 0;
  uint64_t r;
  if (dk && np == 0 && rt_push(m, o->host, slot, iv, ni, fv, ar, ap)) r = 0;
  else { if (dk) rt_drain(); r = hcall(o->host, slot, iv, ni, fv); }
  uint32_t hr = (uint32_t)r;
  if (is_present) px_frame_cap();
  if (is_present) { __atomic_add_fetch(&aot_ns[0], px_now_ns() - pt0, __ATOMIC_RELAXED); __atomic_add_fetch(&aot_frames, 1, __ATOMIC_RELAXED); aot_present_tick(); }
  int occl = is_gd && (o->qtype == 2 || o->qtype == 6 || o->qtype == 8);   /* OCCLUSION, OCCLUSION_PREDICATE, SO_OVERFLOW_PREDICATE: culling hints, never worth stalling the frame on the GPU */
  if (occl && hr == 1) {   /* not ready: answer "visible" now. Culling is only an optimisation; waiting for it serialised CPU and GPU every frame */
    uint64_t pd = iv[1]; uint32_t sz = (uint32_t)iv[2]; int pred = o->qtype != 2;   /* predicate: BOOL FALSE = not occluded; occlusion: a large sample count */
    if (pd && sz >= 8) *(uint64_t *)(uintptr_t)pd = pred ? 0 : 1000000; else if (pd && sz >= 4) *(uint32_t *)(uintptr_t)pd = pred ? 0 : 1000000;
    hr = 0; r = 0; }
  if (is_gd && hr == 1 && (o->qtype == 3 || o->qtype == 4 || o->qtype == 5 || o->qtype == 7)) {   /* TIMESTAMP, TIMESTAMP_DISJOINT, PIPELINE_STATISTICS, SO_STATISTICS: profiling data, never worth a GPU wait; answer now with CPU time / zeros */
    uint64_t pd = iv[1]; uint32_t sz = (uint32_t)iv[2];
    if (pd && sz) {
      memset((void *)(uintptr_t)pd, 0, sz);
      if (o->qtype == 3 && sz >= 8) { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); *(uint64_t *)(uintptr_t)pd = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec; }
      if (o->qtype == 4 && sz >= 8) *(uint64_t *)(uintptr_t)pd = 1000000000ull;   /* frequency 1 GHz, Disjoint = FALSE */
    }
    hr = 0; r = 0; }
  if (is_gd && hr == 1 && g_hdev && g_flush_slot >= 0) {   /* S_FALSE on an event/timestamp query: submit once, then wait for the GPU HERE (short host sleeps) instead of bouncing back to the guest's SwitchToThread spin */
    uint64_t fi[1] = { (uint64_t)(uintptr_t)g_hdev }; float z[4] = { 0 }; hcall(g_hdev, g_flush_slot, fi, 1, z);
    struct timespec t0, t1; clock_gettime(CLOCK_MONOTONIC, &t0);
    for (;;) { r = hcall(o->host, slot, iv, ni, fv); hr = (uint32_t)r; if (hr != 1) break;
      clock_gettime(CLOCK_MONOTONIC, &t1); if ((t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000 >= 4) break;   /* event query: cap the wait at 4 ms */
      usleep(100); }
    __atomic_add_fetch(&aot_ns[1], px_now_ns() - ((uint64_t)t0.tv_sec * 1000000000ull + (uint64_t)t0.tv_nsec), __ATOMIC_RELAXED); }
  if (is_gd && hr == 1) {   /* still not ready after 4 ms: report it finished so the game cannot stall forever (BOOL/UINT64 = 1) */
    uint64_t pd = iv[1]; uint32_t sz = (uint32_t)iv[2]; if (pd && sz >= 8) *(uint64_t *)(uintptr_t)pd = 1; else if (pd && sz >= 4) *(uint32_t *)(uintptr_t)pd = 1;
    static int warned; if (!warned++) fprintf(stderr, "[dxvk] GPU query still not ready after 4 ms: reporting it as finished (result 1)\n");
    hr = 0; r = 0; } if (m->ret && (int32_t)hr < 0) {
    fprintf(stderr, "[dxvk] %s::%s FAILED hr=%#x args:", pi->name, m->name, hr);
    for (int i = 0; i < m->n && i < 6; i++) { uint32_t a = A(i + 1); fprintf(stderr, " %#x", a);
      if (a > 0x10000 && a < 0x80000000u) { const uint32_t *w = (const uint32_t *)(uintptr_t)a; fprintf(stderr, "[%x %x %x %x %x %x]", w[0], w[1], w[2], w[3], w[4], w[5]); } }
    fprintf(stderr, "\n");
  } int ok = !m->ret || (int32_t)hr >= 0 || m->name[0] != 'C';
  for (int p = 0; p < np; p++) {
    Post *q = &post[p]; const uint8_t *h = q->tmp;
    switch (q->kind) {
    case 'O': { void *hp = *(void **)q->tmp; if (hp) { GO *x = wrap(hp, q->ti); G32(q->g, x); if (new_qtype && x) { PX *qx = px_of((uint32_t)(uintptr_t)x); if (qx) qx->qtype = new_qtype; } } else G32(q->g, 0); break; }
    case 'R': { void *hp = *(void **)q->tmp; uint8_t id[16]; memcpy(id, (void *)(uintptr_t)q->n, 16); static const uint8_t unk[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46 };
      int ti = !memcmp(id, unk, 16) ? (int)(pi - PIS) : ti_by_guid(id);
      if (!hp) { G32(q->g, 0); break; }
      if (ti < 0) { fprintf(stderr, "[dxvk] %s::%s: guest asked for an interface that is not in the proxy table (%02x%02x%02x%02x-...)\n", pi->name, m->name, id[3], id[2], id[1], id[0]); void **vt = *(void ***)hp; ((uint32_t (*)(void *))vt[2])(hp); G32(q->g, 0); hr = E_NOINTF_; r = hr; break; }
      G32(q->g, wrap(hp, ti)); break; }
    case 'B': { for (uint32_t j = 0; j < q->n; j++) { void *hp = ((void **)q->tmp)[j]; G32(q->g + 4 * j, hp ? wrap(hp, q->ti) : NULL); } break; }
    case 'C': { uint8_t *g = (uint8_t *)(uintptr_t)q->g; memcpy(g, h, 44); memcpy(g + 44, h + 48, 4); memcpy(g + 48, h + 56, 4); memcpy(g + 52, h + 60, 4); memcpy(g + 56, h + 64, 4); break; }
    case 'a': case 'b': { uint8_t *g = (uint8_t *)(uintptr_t)q->g; conv_wstr(g, h, 128); memcpy(g + 256, h + 512, 16); ST(uint32_t, g + 272, sat(LD(uint64_t, h + 528))); ST(uint32_t, g + 276, sat(LD(uint64_t, h + 536))); ST(uint32_t, g + 280, sat(LD(uint64_t, h + 544))); memcpy(g + 284, h + 552, 8); if (q->kind == 'b') memcpy(g + 292, h + 560, 4); break; }
    case 'w': { uint8_t *g = (uint8_t *)(uintptr_t)q->g; conv_wstr(g, h, 32); memcpy(g + 64, h + 128, 16); memcpy(g + 80, h + 144, 8); ST(uint32_t, g + 88, LD(uint64_t, h + 152)); break; }
    case 'M': case 'T': case 'U': {
      if ((int32_t)hr < 0) break;
      void *hp = *(void **)h; size_t sz = 0;
      if (o->sh[0].cached_sz && o->sh[0].cached_sub == q->sub) sz = o->sh[0].cached_sz;
      else {
        uint8_t d[160]; memset(d, 0, sizeof d);
        static int16_t gd_of[64]; static uint8_t gd_known[64];   /* GetDesc slot: was a string scan per Map */
        int ti_ = (int)(pi - PIS); if (ti_ >= 0 && ti_ < 64 && !gd_known[ti_]) { gd_of[ti_] = (int16_t)slot_by_name(pi, "GetDesc"); gd_known[ti_] = 1; }
        int gd = (ti_ >= 0 && ti_ < 64) ? gd_of[ti_] : slot_by_name(pi, "GetDesc");
        uint64_t gi[2] = { (uint64_t)(uintptr_t)o->host, (uint64_t)(uintptr_t)d }; float z[4] = { 0 };
        if (gd >= 0) hcall(o->host, gd, gi, 2, z);
        if (q->kind == 'M') sz = LD(uint32_t, d);
        else { uint32_t w = LD(uint32_t, d), ht = LD(uint32_t, d + 4), dp = q->kind == 'U' ? LD(uint32_t, d + 8) : 1, ml = LD(uint32_t, d + (q->kind == 'U' ? 12 : 8)), fmt = LD(uint32_t, d + 16), mip = ml ? q->sub % ml : 0; (void)w;
          ht = ht >> mip; if (!ht) ht = 1; if ((fmt >= 70 && fmt <= 84) || (fmt >= 94 && fmt <= 99)) ht = (ht + 3) / 4; dp = dp >> mip; if (!dp) dp = 1;
          uint32_t pitch = LD(uint32_t, h + 8); sz = (size_t)pitch * ht; if (q->kind == 'U') sz = (size_t)LD(uint32_t, h + 12) * dp; }
        if (sz) { o->sh[0].cached_sz = sz; o->sh[0].cached_sub = q->sub; }
      }
      if (!hp || !sz) { fprintf(stderr, "[dxvk] %s::Map: cannot size the mapped region (sz=%zu)\n", pi->name, sz); break; }
      int si = -1; for (int i = 0; i < 4; i++) if (!o->sh[i].g) { si = i; break; }
      if (si < 0) { fprintf(stderr, "[dxvk] too many concurrent maps on one resource\n"); break; }
      Shadow *sp_ = &o->sh[si]; void *g = NULL; size_t gcap = sz; int reused = 0; if (sp_->spare && sp_->spcap >= sz) { reused = 1; g = sp_->spare; gcap = sp_->spcap; sp_->spare = NULL; sp_->spcap = 0; } else { if (sp_->spare) { aot_gfree(sp_->spare); sp_->spare = NULL; sp_->spcap = 0; } g = aot_gmalloc(sz); } if (!g) { fprintf(stderr, "[dxvk] Map: out of low memory for %zu bytes\n", sz); break; }
      /* What has to be copied in is decided by the map mode, so only the modes that need it pay:
           DISCARD (4)  - the contents are undefined, the app writes what it uses: no copy, no zeroing
                          (zeroing the whole subresource per map was pure traffic for nothing);
           NO_OVERWRITE (5) - the app cannot read the old contents, and the shadow still mirrors the host
                          unless something else touched the resource in between (sv);
           READ/WRITE/READ_WRITE - the app may read, so the current contents must be there. */
      if (q->type == 4) { }
      else if (q->type == 5 && reused && sp_->sv_gen == g_sv_gen && sp_->sub == q->sub) { }   /* only a retained block still holds the host contents; a fresh one is garbage */
      else if (sp_->clean && sp_->clean_sz == sz && sp_->clean_sub == q->sub && sp_->sv_gen == g_sv_gen) { memcpy(g, sp_->clean, sz); }
      else { memcpy(g, hp, sz); m_up += sz; }
      if (!m_logged) { m_logged = 1; fprintf(stderr, "[dxvk] Map: DISCARD maps are not zero-filled; NO_OVERWRITE maps skip the up-copy while the shadow is current\n"); }
      sp_->g = g; sp_->h = hp; sp_->sz = sz; sp_->sub = q->sub; sp_->type = q->type; sp_->gcap = gcap; sp_->sv_gen = g_sv_gen;
      uint32_t *gs = (uint32_t *)(uintptr_t)q->g; if (q->kind == 'M') gs[0] = (uint32_t)(uintptr_t)g; else { gs[0] = (uint32_t)(uintptr_t)g; gs[1] = LD(uint32_t, h + 8); if (q->kind == 'U') gs[2] = LD(uint32_t, h + 12); }
      break; }
    }
  }
  (void)ok;
  if ((mf & MF_RELEASE) && (uint32_t)r == 0) unwrap_dead(o);
  return m->ret ? (uint32_t)r : 0;
}
/* ---- creation: D3D10CreateDeviceAndSwapChain -> real DXVK ---- */
static void *hd[3]; static int inited; static void *g_fac; static int g_tier = -1;
extern void *aot_present_window(void);
static void *sym(const char *n) { for (int i = 0; i < 3; i++) if (hd[i]) { void *p = dlsym(hd[i], n); if (p) return p; } return NULL; }
/* DXVK tiers, newest first. Tier 0 keeps the original library names; the others carry a suffix so all three sets can sit side by side in the APK
   (build.sh renames them and rewrites their DT_NEEDED entries). A tier is taken only if a real probe works on this phone's Vulkan driver:
   instance + adapter + D3D10 device. Otherwise the next, older tier is tried; if none works the caller falls back to the built-in emulation. */
#define NTIER 3
static const char *const tier_sfx[NTIER] = { "", "_t1", "_t2" };
static const char *const tier_ver[NTIER] = { "3.1.1", "2.4.1", "1.9.2 (native 1.x line)" };
static void *g_win;
/* ---- Turnip (Mesa Freedreno) instead of the phone's stock Adreno driver ----
   libadrenotools opens a private copy of the system Vulkan loader whose driver slot is filled with the Turnip ICD that build.sh staged in the APK
   (libturnip_a8xx.so for Adreno 8xx, libturnip_a7xx.so for 6xx/7xx). Its vkGetInstanceProcAddr is handed to DXVK through AOT_VK_GIPA (patch_vkloader.py),
   so only DXVK 3.1.1 / 2.4.1 use it; the 1.9.2 tier links the system loader and stays on the stock driver.
   Choice: AOT_GPU_DRIVER or a one-word file gpu_driver.txt in the game folder: auto (default) | system | turnip | turnip_a8xx | turnip_a8xx_patched | turnip_a7xx.
   auto = Turnip when the GPU model is readable and a matching driver is in the APK. Any failure (driver missing, loader refused, no device, no
   DXVK device) drops back to the stock driver and says so in the log. */
#ifdef __ANDROID__
#include <adrenotools/driver.h>
static int g_turnip;
static void turnip_off(void) { unsetenv("AOT_VK_GIPA"); g_turnip = 0; }
static void turnip_setup(void) {
  char mode[100] = "auto"; const char *e = getenv("AOT_GPU_DRIVER");
  if (e && *e) snprintf(mode, sizeof mode, "%s", e);
  else { FILE *f = fopen("gpu_driver.txt", "r"); if (f) { char b[100]; if (fgets(b, sizeof b, f)) { b[strcspn(b, " \t\r\n")] = 0; if (b[0]) snprintf(mode, sizeof mode, "%s", b); } fclose(f); } }
  if (!strcmp(mode, "system")) { fprintf(stderr, "[gpu] driver: stock Adreno driver (gpu_driver = system)\n"); return; }
  char model[64] = ""; { FILE *f = fopen("/sys/class/kgsl/kgsl-3d0/gpu_model", "r"); if (f) { if (fgets(model, sizeof model, f)) model[strcspn(model, "\r\n")] = 0; fclose(f); } }
  int n = 0; for (const char *q = model; *q; q++) if (*q >= '0' && *q <= '9') { n = atoi(q); break; }
  const char *drv = NULL;
  static char pick[96];
  if (!strncmp(mode, "turnip:", 7) && !strchr(mode + 7, '/') && !strstr(mode + 7, "..") && !strncmp(mode + 7, "libturnip_", 10)) { snprintf(pick, sizeof pick, "%s", mode + 7); drv = pick; }
  else if (!strcmp(mode, "turnip_a8xx_patched")) drv = "libturnip_a8xx_patched.so"; else if (!strcmp(mode, "turnip_a8xx")) drv = "libturnip_a8xx.so"; else if (!strcmp(mode, "turnip_a7xx")) drv = "libturnip_a7xx.so";
  else if (n >= 800) drv = "libturnip_a8xx.so"; else if (n >= 600) drv = "libturnip_a7xx.so";
  if (!drv) { fprintf(stderr, "[gpu] driver: stock Adreno driver (GPU model \"%s\" is not one Turnip is chosen for; put turnip_a8xx or turnip_a7xx in gpu_driver.txt to force one)\n", model); return; }
  Dl_info di; char dir[600];
  if (!dladdr((void *)turnip_setup, &di) || !di.dli_fname) { fprintf(stderr, "[gpu] driver: stock Adreno driver (cannot locate the app's library folder)\n"); return; }
  snprintf(dir, sizeof dir, "%s", di.dli_fname); { char *sl = strrchr(dir, '/'); if (!sl) return; sl[1] = 0; }   /* nativeLibraryDir, with the trailing slash adrenotools expects */
  char full[700]; snprintf(full, sizeof full, "%s%s", dir, drv);
  if (access(full, R_OK) != 0) { fprintf(stderr, "[gpu] driver: stock Adreno driver (%s is not in this APK)\n", drv); return; }
  void *h = adrenotools_open_libvulkan(RTLD_NOW, ADRENOTOOLS_DRIVER_CUSTOM, NULL, dir, dir, drv, NULL, NULL);
  void *gipa = h ? dlsym(h, "vkGetInstanceProcAddr") : NULL;
  if (!gipa) { fprintf(stderr, "[gpu] driver: stock Adreno driver (libadrenotools could not open a Vulkan loader for %s)\n", drv); return; }
  char b[32]; snprintf(b, sizeof b, "%llx", (unsigned long long)(uintptr_t)gipa); setenv("AOT_VK_GIPA", b, 1); g_turnip = 1;
  fprintf(stderr, "[gpu] driver: Turnip (%s) for GPU \"%s\"; DXVK 3.1.1 / 2.4.1 use it, the 1.9.2 tier uses the stock driver\n", drv, model);
}
#else
static int g_turnip; static void turnip_off(void) {} static void turnip_setup(void) {}
#endif
/* Load one tier's three libraries and hand them the window. No device is created here: tier 0 then runs exactly the path it always did, and a
   newer tier is only given up on if the real factory/adapter/device creation below fails on this phone's driver. */
static int load_tier(int t) {
  static const char *const base[3] = { "libdxvk_dxgi", "libdxvk_d3d11", "libdxvk_d3d10core" };
  void *h[3];
  for (int i = 0; i < 3; i++) {
    char n[64]; snprintf(n, sizeof n, "%s%s.so", base[i], tier_sfx[t]);
    h[i] = dlopen(n, RTLD_NOW | (t == 0 ? RTLD_GLOBAL : RTLD_LOCAL));   /* older tiers stay local so their symbols never bind into another tier */
    if (!h[i]) { fprintf(stderr, "[dxvk] tier %d (DXVK %s): %s unavailable: %s\n", t, tier_ver[t], n, dlerror()); return -1; }
  }
  for (int i = 0; i < 3; i++) { hd[i] = h[i]; void (*sw)(void *) = dlsym(hd[i], "dxvk_android_set_window"); if (sw) sw(g_win); }
  g_fac = NULL; g_tier = t; return 0;
}
static int next_tier(void) {   /* the current tier failed to produce a device: move to the next older one that is present */
  for (int t = g_tier + 1; t < NTIER; t++) if (load_tier(t) == 0) { fprintf(stderr, "[dxvk] falling back to DXVK %s (tier %d)\n", tier_ver[t], t); return 1; }
  return 0;
}
static int init_dxvk(void) {
  if (inited) return inited > 0 ? 0 : -1; inited = -1;
  if (!aot_is_pe32) return -1;
  setenv("DXVK_LOG_PATH", "none", 0);
  /* The state cache is what carries compiled pipelines from one run to the next; with it off every pipeline is
     compiled again, which is the dxvk-shader-<n> CPU seen in the profile. The game data folder is this process's
     working directory (android_main.c and win_file.c chdir into it before any D3D object exists), so name it
     explicitly instead of inheriting whatever cwd we were started with. overwrite=0 keeps a user override. */
  { char cd[512]; if (getcwd(cd, sizeof cd)) setenv("DXVK_STATE_CACHE_PATH", cd, 0); }
  setenv("DXVK_STATE_CACHE", "1", 0);
  { char cd[512]; if (getcwd(cd, sizeof cd)) setenv("DXVK_SHADER_CACHE_PATH", cd, 0); }   /* DXVK 3.x warned "No path found for shader cache": every pipeline was recompiled each run (the 6-16 fps hitches) */
  g_win = aot_present_window(); if (!g_win) { fprintf(stderr, "[dxvk] no Android window yet\n"); return -1; }
  { char b[32]; snprintf(b, sizeof b, "%llx", (unsigned long long)(uintptr_t)g_win); setenv("AOT_ANDROID_WINDOW", b, 1); }
  turnip_setup();
  int t0 = 0; { const char *e = getenv("AOT_DXVK_TIER"); if (e && e[0] >= '0' && e[0] < '0' + NTIER) t0 = e[0] - '0'; }   /* testing: start at an older tier */
  g_tier = t0 - 1;
  if (!next_tier()) { fprintf(stderr, "[dxvk] no DXVK tier is available (using the built-in D3D10 emulation)\n"); return -1; }
  fprintf(stderr, "[dxvk] using DXVK %s (tier %d)\n", tier_ver[g_tier], g_tier);
  inited = 1; return 0;
}
static void *fac_get(void) {
  if (g_fac || init_dxvk() != 0) return g_fac;
  uint32_t (*cf)(const void *, void **) = (uint32_t (*)(const void *, void **))sym("CreateDXGIFactory1"); int tf = ti_by_name("IDXGIFactory1");
  if (!cf || tf < 0) return NULL;
  uint32_t hr = cf(PIS[tf].guid, &g_fac); if ((int32_t)hr < 0) { fprintf(stderr, "[dxvk] CreateDXGIFactory1 failed %#x\n", hr); g_fac = NULL; }
  return g_fac;
}
/* the game's own CreateDXGIFactory must return a DXVK factory, otherwise its swapchain is the old emulated one */
uint64_t aot_dxvk_factory(uint64_t out) {
  void *f = fac_get(); if (!f) return (uint64_t)-1;
  G32(out, wrap(f, ti_by_name("IDXGIFactory1"))); return 0;
}
uint64_t aot_dxvk_d3d10_create(uint64_t dev_out, uint64_t sc_out, uint64_t sc_desc) {
  if (init_dxvk() != 0) return (uint64_t)-1;
  typedef uint32_t (*CF)(const void *, void **); typedef uint32_t (*CD)(void *, void *, uint32_t, uint32_t, void **);
  int tf = ti_by_name("IDXGIFactory1"), tdev = ti_by_name("ID3D10Device"), tsc = ti_by_name("IDXGISwapChain");
  void *fac = NULL, *ad = NULL, *dev = NULL, *sc = NULL; uint32_t hr = 0;
  for (;;) {   /* one pass per tier: the first tier whose driver support is good enough to create the device wins */
    rt_drain(); CF cf = (CF)sym("CreateDXGIFactory1"); CD cd = (CD)sym("D3D10CoreCreateDevice");
    ad = NULL; dev = NULL; hr = (uint32_t)-1;
    if (!cf || !cd) fprintf(stderr, "[dxvk] missing entry points in tier %d\n", g_tier);
    else if (!(fac = fac_get())) fprintf(stderr, "[dxvk] tier %d: no factory\n", g_tier);
    else {
      { uint64_t iv[3] = { (uint64_t)(uintptr_t)fac, 0, (uint64_t)(uintptr_t)&ad }; float z[4] = { 0 }; hr = (uint32_t)hcall(fac, slot_by_name(&PIS[tf], "EnumAdapters"), iv, 3, z); }
      if ((int32_t)hr < 0) fprintf(stderr, "[dxvk] EnumAdapters failed %#x\n", hr);
      else { hr = cd(fac, ad, 0, 0xA000, &dev); if ((int32_t)hr < 0) fprintf(stderr, "[dxvk] D3D10CoreCreateDevice failed %#x\n", hr); }
    }
    if ((int32_t)hr >= 0 && dev) break;
    if (g_turnip) { fprintf(stderr, "[gpu] DXVK could not create a device on Turnip (hr=%#x); retrying tier %d on the stock driver\n", hr, g_tier); turnip_off(); g_fac = NULL; continue; }
    if (!next_tier()) return (int32_t)hr < 0 ? hr : (uint64_t)-1;
  }
  if (sc_out) {
    uint8_t d[72]; conv_scd_in((const uint8_t *)(uintptr_t)sc_desc, d);
    uint64_t iv[4] = { (uint64_t)(uintptr_t)fac, (uint64_t)(uintptr_t)dev, (uint64_t)(uintptr_t)d, (uint64_t)(uintptr_t)&sc }; float z[4] = { 0 };
    hr = (uint32_t)hcall(fac, slot_by_name(&PIS[tf], "CreateSwapChain"), iv, 4, z);
    if ((int32_t)hr < 0) { fprintf(stderr, "[dxvk] CreateSwapChain failed %#x\n", hr); return hr; }
    G32(sc_out, wrap(sc, tsc));
  }
  fprintf(stderr, "[dxvk] host ID3D10Device=%p vtbl=%p\n", dev, dev ? *(void **)dev : NULL);
  g_hdev = dev; g_flush_slot = slot_by_name(&PIS[tdev], "Flush");
  G32(dev_out, wrap(dev, tdev)); fprintf(stderr, "[dxvk] D3D10 device + swapchain created through DXVK\n"); return 0;
}
