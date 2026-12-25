/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#include "common.h"
#include "types.h"
#include "event.h"
#include "backend.h"
#include "bridges.h"
#include "status.h"
#include "shared.h"
#include "autotune.h"

// How much longer a bridge is allowed to run per launch than a compute kernel is.
//
// TARGET_MSEC in backend.c is set for a kernel on a GPU, where a short launch is what keeps a
// display drawing. A bridge that replaced the loop kernel never enters that queue, which is the same
// reason the TDR limit is waived for it further down in this file.
//
// It also pays far more for a short launch than a GPU does. A bridge unit that is wide internally runs
// a launch's candidates through its whole compute array and then drains it, so the waste is one
// array-fill per launch rather than a fixed overhead, and it grows as the launch gets shorter. On such
// a unit the 96 ms budget has been measured costing five to eleven percent of throughput, against
// about 1.2 percent for a GPU running -m 1000. So the bridge is given a multiple of the kernel budget
// rather than the same one.

#define BRIDGE_TARGET_MSEC_SCALE 4

// How many of a wide unit's own waves a launch should hold, and how far past the time budget the
// floor may push to get them. See autotune_wide_accel, where they are used.

#define BRIDGE_WAVES_MIN        8
#define BRIDGE_WAVES_MSEC_SCALE 4

int find_tuning_function (hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED hc_device_param_t *device_param)
{
  hashconfig_t *hashconfig = hashcat_ctx->hashconfig;

  if (hashconfig->attack_exec == ATTACK_EXEC_INSIDE_KERNEL)
  {
    if (is_opti_kernel_no_pcfg (hashcat_ctx) == true)
    {
      return KERN_RUN_1;
    }
    else
    {
      return KERN_RUN_4;
    }
  }
  else
  {
    return KERN_RUN_2;
  }

  return -1;
}

// How many work items a launch may have.
//
// The association attack pairs each candidate with one hash, so the work item id is also the index
// into the salt array: attack mode 9 defines SALT_POS_HOST as pws_pos plus the global id. A launch
// with more work items than there are salts reads past the end of salt_bufs, which on a discrete GPU
// is an illegal access rather than a wrong answer. Every launch autotune makes has to be trimmed,
// not only the one that times the loop kernel.

static u32 autotune_kernel_power (hashcat_ctx_t *hashcat_ctx, const u32 kernel_power)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->attack_mode != ATTACK_MODE_ASSOCIATION) return kernel_power;

  const hashes_t *hashes = hashcat_ctx->hashes;

  const u32 salts_cnt = hashes->salts_cnt;

  if (kernel_power > salts_cnt) return salts_cnt;

  return kernel_power;
}

// What one unit of accel is worth on this device.
//
// A bridge counts its work in units rather than in waves of threads, so there it is the multiple the
// bridge asks for and the thread count does not enter. backend.c sizes the pws buffer by the same
// rule, at the size_pws assignment, so a launch built any other way runs off the end of it.

static u32 autotune_hardware_power (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u32 threads)
{
  const hashconfig_t *hashconfig = hashcat_ctx->hashconfig;

  if (bridge_active (hashcat_ctx, device_param->bridge_link_device) == true)
  {
    return bridge_workitem_multiple (hashcat_ctx, device_param->bridge_link_device);
  }

  const u32 processors = (hashconfig->opts_type & OPTS_TYPE_MP_MULTI_DISABLE)     ? 1 : device_param->device_processors;
  const u32 width      = (hashconfig->opts_type & OPTS_TYPE_THREAD_MULTI_DISABLE) ? 1 : threads;

  return processors * width;
}

static double try_run_kern (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u32 kern_run, const u32 kernel_accel, const u32 kernel_loops, const u32 kernel_threads)
{
  hashconfig_t *hashconfig = hashcat_ctx->hashconfig;

  device_param->kernel_param.loop_pos = 0;
  device_param->kernel_param.loop_cnt = kernel_loops; // not a bug, both need to be set
  device_param->kernel_param.il_cnt   = kernel_loops; // because there's two variables for inner iters for slow and fast hashes

  const u32 hardware_power = autotune_hardware_power (hashcat_ctx, device_param, kernel_threads);

  u32 kernel_power_try = autotune_kernel_power (hashcat_ctx, hardware_power * kernel_accel);

  // the count a bridge advertises is a maximum it cannot be asked to exceed, so a probe has to
  // respect it the same way the production launch does. the accel is derived by rounding that
  // count up to a whole hardware_power step, so kernel_power_try lands above it whenever the two
  // are not multiples of each other. that is the case this trims.

  if (hashconfig->bridge_type & BRIDGE_TYPE_REPLACE_LOOP)
  {

    const u32 workitem_count = bridge_workitem_count (hashcat_ctx, device_param->bridge_link_device);

    // Zero means no bridge answered, and clamping to it would autotune the mode down to no work at
    // all. backend_session_begin refuses that case before autotune ever runs, so this only has to
    // avoid making it worse.

    if ((workitem_count > 0) && (kernel_power_try > workitem_count))
    {
      kernel_power_try = workitem_count;
    }
  }

  const u32 kernel_threads_sav = device_param->kernel_threads;

  device_param->kernel_threads = kernel_threads;

  // when a bridge replaced the loop kernel, that kernel is empty and timing it measures
  // nothing. time the bridge instead, which is the unit that actually does the work.

  if (hashconfig->bridge_type & BRIDGE_TYPE_REPLACE_LOOP)
  {
    run_bridge_loop (hashcat_ctx, device_param, 0, kernel_power_try, 0, kernel_loops, true);
  }
  else
  {
    run_kernel (hashcat_ctx, device_param, kern_run, 0, kernel_power_try, true, 0, true);
  }

  device_param->kernel_threads = kernel_threads_sav;

  const double exec_msec_prev = get_avg_exec_time (device_param, 1);

  return exec_msec_prev;
}

static double try_run (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u32 kernel_accel, const u32 kernel_loops, const u32 kernel_threads)
{
  const u32 kern_run = find_tuning_function (hashcat_ctx, device_param);

  const double exec_msec = try_run_kern (hashcat_ctx, device_param, kern_run, kernel_accel, kernel_loops, kernel_threads);

  return exec_msec;
}

static double try_run_times_kern (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u32 kern_run, const u32 kernel_accel, const u32 kernel_loops, const u32 kernel_threads, const int times)
{
  double exec_msec_best = try_run_kern (hashcat_ctx, device_param, kern_run, kernel_accel, kernel_loops, kernel_threads);

  for (int i = 1; i < times; i++)
  {
    double exec_msec = try_run_kern (hashcat_ctx, device_param, kern_run, kernel_accel, kernel_loops, kernel_threads);

    if (exec_msec > exec_msec_best) continue;

    exec_msec_best = exec_msec;
  }

  return exec_msec_best;
}

static double try_run_times (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u32 kernel_accel, const u32 kernel_loops, const u32 kernel_threads, const int times)
{
  const u32 kern_run = find_tuning_function (hashcat_ctx, device_param);

  const double exec_msec = try_run_times_kern (hashcat_ctx, device_param, kern_run, kernel_accel, kernel_loops, kernel_threads, times);

  return exec_msec;
}

// Does one bridge unit have width inside it?
//
// A wide unit computes in waves of one candidate per lane and pays a start and finish cost on every
// call. A unit that is one CPU thread reports a multiple of 1 and pays almost nothing to be called
// more often. The two want opposite things from kernel_loops, so they are told apart here rather than
// treated alike as "a bridge". Handing the CPU bridges the whole iteration space measured 4 percent
// slower on 70100.

static bool autotune_wide_unit (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param)
{
  const hashconfig_t *hashconfig = hashcat_ctx->hashconfig;

  if (bridge_active (hashcat_ctx, device_param->bridge_link_device) == false) return false;

  if ((hashconfig->bridge_type & BRIDGE_TYPE_REPLACE_LOOP) == 0) return false;

  if (hashconfig->attack_exec == ATTACK_EXEC_INSIDE_KERNEL) return false;

  const u32 workitem_multiple = bridge_workitem_multiple (hashcat_ctx, device_param->bridge_link_device);

  const bool wide = (workitem_multiple > 1);

  return wide;
}

// A wide unit takes the whole iteration space in one call.
//
// Every call pays the start and finish cost, so a chunked iteration space pays it once per chunk. A
// bridge that cannot resume a candidate part way through has to split the candidates instead, and
// below the unit's own width the unit then runs partly idle.
//
// The largest iteration count of any salt is taken, not the first salt's. A salt with fewer
// iterations simply finishes in its first call, while one with more would otherwise be chunked.

static u32 autotune_wide_loops (hashcat_ctx_t *hashcat_ctx, const u32 loops_min, const u32 loops_max)
{
  const hashes_t *hashes = hashcat_ctx->hashes;

  u32 salt_iter_max = 0;

  if ((hashes != NULL) && (hashes->salts_buf != NULL))
  {
    for (u32 salt_pos = 0; salt_pos < hashes->salts_cnt; salt_pos++)
    {
      salt_iter_max = MAX (salt_iter_max, hashes->salts_buf[salt_pos].salt_iter);
    }
  }

  u32 loops = loops_max;

  if (salt_iter_max > 0) loops = MIN (loops, salt_iter_max);

  loops = MAX (loops, loops_min);

  return loops;
}

// A wide unit's launch is sized in waves, not in milliseconds.
//
// kernel_accel counts waves here, because a bridged device's hardware_power is the unit's own width.
// Efficiency depends on the number of waves in a launch, because each launch pays the start and finish
// cost once.
//
// A launch sized by time alone loses waves as the iteration count rises, which collapses it exactly
// where the hash is slowest. So the target is BRIDGE_WAVES_MIN waves, and the time budget only caps
// how far the floor may stretch to reach it. That cap is what a user waits for: the status line, a
// pause, an abort and --runtime all wait for the launch in flight. At a higher iteration count the
// waves shrink to stay under the cap, down to one, which cannot be split.
//
// Two launches give the cost of a wave and of the start and finish. Every probe on a bridge is a real
// launch of the whole iteration space, so the size is computed from them rather than searched.

static u32 autotune_wide_accel (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u32 kernel_loops, const u32 kernel_threads, const u32 kernel_accel_min, const u32 kernel_accel_max, const double target_msec)
{
  const u32 accel_1 = kernel_accel_min;
  const u32 accel_2 = MIN (accel_1 * 2, kernel_accel_max);

  // The first launch at the full iteration count can carry a one-off cost of its own, so the low point
  // is the better of two. Taken from a single launch, that cost reads as a much cheaper wave and sizes
  // the launch several times too long.

  const double msec_1 = try_run_times (hashcat_ctx, device_param, accel_1, kernel_loops, kernel_threads, 2);

  double per_wave = msec_1 / (double) accel_1;

  if (accel_2 > accel_1)
  {
    const double msec_2 = try_run_times (hashcat_ctx, device_param, accel_2, kernel_loops, kernel_threads, 1);

    const double slope = (msec_2 - msec_1) / (double) (accel_2 - accel_1);

    if (slope > 0) per_wave = slope;
  }

  if (per_wave <= 0) return kernel_accel_min;

  // whatever the line does not explain is the start and finish, and it is paid once per launch

  const double fixed_msec = MAX (0, msec_1 - (per_wave * (double) accel_1));

  const double waves_budget  = (target_msec - fixed_msec) / per_wave;
  const double waves_stretch = ((target_msec * BRIDGE_WAVES_MSEC_SCALE) - fixed_msec) / per_wave;

  double waves = MAX (waves_budget, MIN ((double) BRIDGE_WAVES_MIN, waves_stretch));

  waves = MAX (waves, 1);
  waves = MAX (waves, (double) kernel_accel_min);
  waves = MIN (waves, (double) kernel_accel_max);

  const u32 accel = (u32) waves;

  if (getenv ("HASHCAT_AUTOTUNE2_VERBOSE") != NULL)
  {
    event_log_info (hashcat_ctx, "AT2 wide #%02u loops=%u wave=%.3f fixed=%.3f budget=%.1f stretch=%.1f -> accel=%u", device_param->device_id + 1, kernel_loops, per_wave, fixed_msec, waves_budget, waves_stretch, accel);
  }

  return accel;
}

// The workgroup size, taken from what the runtime already knows and without launching anything.
//
// kernel_wgs is the register limit the runtime has already resolved for this kernel, so register
// pressure is accounted for without asking for a register count, which OpenCL cannot portably
// answer. Where a kernel uses local memory, that caps how many groups a compute unit holds at once.
//
// The size is rounded down to a whole wave, and no further.
//
// Rounding to a whole group of SIMD units as well was tried, because on an RX 7900 XTX running -m 0
// every multiple of 4 waves lands within 0.8 percent of the best result while 192, 320 and 448
// threads lose 6 to 10 percent. That plateau is real, but it never reaches this function. Over 375
// modes on seven devices spanning CUDA, HIP, Metal, OpenCL and a CPU, the extra rounding did not
// change one answer: the caps kernel_wgs hands out are either already whole multiples of 4 waves, or
// small enough that rounding to them leaves nothing and the wave rounding below is what runs anyway.
//
// Not asking for the SIMD count is worth more than the rounding would have been. Only AMD's OpenCL
// runtime reports it, as CL_DEVICE_SIMD_PER_COMPUTE_UNIT_AMD. CUDA has no attribute for it and
// NVIDIA's own answer is a compute capability table inside cuda_occupancy.h. HIP has none either,
// and reaching the value through HSA gives a per-CU count that reads 2 on RDNA where OpenCL reads 4.
// Metal does not expose it at all. A constant that changes nothing is not worth that.

// The largest workgroup the runtime will accept, rounded down to a whole wave. This is where the
// search starts, not where it ends. Taking it as the answer costs 11 to 14 percent on an Arc A770,
// where a kernel compiled to SIMD8 puts 128 hardware threads in a 1024 wide group and fills a whole
// Xe core with one group.

static u32 autotune2_threads_max (const hc_device_param_t *device_param, const u32 kernel_threads_min, const u32 kernel_threads_max)
{
  const u32 wave = (device_param->device_preferred_wgs_multiple > 0) ? device_param->device_preferred_wgs_multiple : 32;

  u32 cap = kernel_threads_max;

  if (device_param->device_maxworkgroup_size > 0) cap = MIN (cap, (u32) device_param->device_maxworkgroup_size);

  u32 threads = cap - (cap % wave);

  if (threads < kernel_threads_min) threads = kernel_threads_min;
  if (threads > kernel_threads_max) threads = kernel_threads_max;
  if (threads < 1) threads = 1;

  return threads;
}

// How close two thread counts have to be before the smaller one is not worth another launch.

#define AUTOTUNE2_THREADS_TIE 0.02

// The most candidates the walk will pay for.

#define AUTOTUNE2_THREADS_STEPS 5

// Measure the workgroup size rather than compute it.
//
// Nothing a runtime reports predicts this. On an A770 the maximum is 11 to 14 percent slower than
// half of it on some kernels and identical on others, and the kernels cannot be told apart by
// CL_KERNEL_WORK_GROUP_SIZE, local memory, spill size, or the preferred multiple. Measured across
// four devices the axis is worth nothing on an RX 7900 XTX, worth 19 percent once on an RTX 4090,
// and worth 11 to 14 percent repeatedly on an Arc. So it is searched, not derived.
//
// The walk holds kernel_power constant, halving threads and doubling accel, so every candidate does
// the same work and only the shape of the launch changes. Comparing at a fixed accel instead would
// shrink the launch as threads fall and measure saturation rather than the workgroup size, which is
// the mistake that made an early experiment of ours read 42 times below the real operating point.
//
// Candidates are walked downward from the ceiling and the walk stops as soon as two in a row agree,
// because past the point where a device stops caring, every smaller size ties.

static u32 autotune2_threads_walk (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u32 threads_hi, const u32 kernel_threads_min, const u32 accel_hi, const u32 accel_min, const u32 accel_max, const u32 loops)
{
  // The thread count does not reach a wide bridge unit, so a walk would spend whole bridge launches
  // comparing equal settings.

  if (autotune_wide_unit (hashcat_ctx, device_param) == true) return threads_hi;

  const u32 wave = (device_param->device_preferred_wgs_multiple > 0) ? device_param->device_preferred_wgs_multiple : 32;

  const u32 threads_lo = MAX (kernel_threads_min, wave);

  if (threads_hi <= threads_lo) return threads_hi;

  const u64 work_unit = (u64) threads_hi * (u64) accel_hi;

  double best_rate = 0;
  u32    best_threads = threads_hi;

  u32 ties = 0;

  u32 threads = threads_hi;

  for (u32 step = 0; step < AUTOTUNE2_THREADS_STEPS; step++)
  {
    u64 accel64 = work_unit / (u64) threads;

    if (accel64 < (u64) accel_min) accel64 = accel_min;
    if (accel64 > (u64) accel_max) accel64 = accel_max;

    const u32 accel = (u32) accel64;

    const double msec = try_run_times (hashcat_ctx, device_param, accel, loops, threads, 2);

    if (msec > 0)
    {
      // Candidates per millisecond, not milliseconds per thread. The clamp above can leave two
      // candidates carrying different amounts of work, and only a rate compares those honestly.

      const double rate = ((double) threads * (double) accel) / msec;

      if (rate > (best_rate * (1.0 + AUTOTUNE2_THREADS_TIE)))
      {
        best_rate    = rate;
        best_threads = threads;

        ties = 0;
      }
      else
      {
        if (rate > best_rate) best_rate = rate;

        ties++;

        if (ties >= 2) break;
      }
    }

    u32 next = threads / 2;

    next = next - (next % wave);

    if (next < threads_lo) break;
    if (next == threads) break;

    threads = next;
  }

  // Halving can only land on threads_hi / 2^n and the answer is not always there. The stock tuner
  // picks 896 threads for -m 1000 on an RTX 4090, which is 28 waves and no power of two, because
  // its ladder steps by a wave rather than by halving. Two bisections between the winner and the
  // candidate above it reach exactly that, for two more launches.

  u32 lo = best_threads;
  u32 hi = (best_threads <= (threads_hi / 2)) ? best_threads * 2 : threads_hi;

  for (u32 refine = 0; refine < 2; refine++)
  {
    if (hi <= lo) break;

    u32 mid = lo + ((hi - lo) / 2);

    mid = mid - (mid % wave);

    if (mid <= lo) break;
    if (mid >= hi) break;

    u64 accel64 = work_unit / (u64) mid;

    if (accel64 < (u64) accel_min) accel64 = accel_min;
    if (accel64 > (u64) accel_max) accel64 = accel_max;

    const u32 accel = (u32) accel64;

    const double msec = try_run_times (hashcat_ctx, device_param, accel, loops, mid, 2);

    if (msec <= 0) break;

    const double rate = ((double) mid * (double) accel) / msec;

    if (rate > best_rate)
    {
      best_rate    = rate;
      best_threads = mid;

      lo = mid;
    }
    else
    {
      hi = mid;
    }
  }

  return best_threads;
}

// Fit the launch to the target time instead of walking towards it.
//
//   msec = accel * (F + loops * P)
//
// P is what one loop iteration costs for one unit of accel, F what a unit of accel costs whatever
// the loop count. Two runs at one accel and two loop counts give both. The two are not
// interchangeable: an iteration is cheaper than the same work added through accel, because the loop
// kernel loads its state once and iterates, where accel pays that load again for every work item.
// Measured, an iteration is 2.2 times cheaper on -m 1800 and 9.4 times on -m 0. So loops are taken
// as high as the target allows and accel is given what is left.

// Fit the launch to the time budget, then choose how to spend it.
//
//   msec = accel * (F + loops * P)
//
// P is what one loop iteration costs for one unit of accel, F what a unit of accel costs whatever
// the loop count. Two runs at one accel and two loop counts give both, and from them any accel can
// be paired with the loop count that lands on the budget.
//
// Which pairing is best is not something the line can answer. Throughput under the line works out
// proportional to loops / (F + loops * P), which always rises with loops, so the line says take
// loops as high as they go. Measured on -m 1800 that is wrong by 9 percent: at a fixed 9.4 ms,
// accel 1 with loops 286 reaches 422 kH/s where accel 5 with loops 62 reaches 461. Below a few
// workgroups per compute unit nothing overlaps a group's tail, and the cost per unit of work is
// higher than the line assumes. Where that turns over is a property of the kernel, not the device:
// -m 0 on the same card has not turned over by accel 128.
//
// So the candidates are built by arithmetic and a few of them are measured. All of them cost the
// same time by construction, so the comparison is fair, and the fastest one is taken.

// How long a calibration probe has to run before its result is a measurement rather than timer noise.
// The launches that defeated the fit came back at 0.002 ms to 0.34 ms, and two of them were identical
// to the last digit, so anything below about a millisecond carries no slope worth fitting.

#define AUTOTUNE2_PROBE_MSEC 1.0

// What one launch costs outside the kernel try_run times.
//
// try_run times a single kernel: the loop kernel for a slow hash, and the one kernel a fast hash
// computes inside. A real launch also runs init and comp once for the whole set of candidates, and
// that cost is spread over accel * hardware_power of them. It is the reason a low accel is slower
// than the loop kernel timings alone suggest, and the reason the search finds a knee it cannot
// explain. A fast hash has no separate init and comp, so this is zero there and the knee is absent,
// which is what -m 0 measures.

static double autotune2_fixed_msec (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u32 accel, const u32 threads)
{
  const hashconfig_t *hashconfig = hashcat_ctx->hashconfig;

  if (hashconfig->attack_exec == ATTACK_EXEC_INSIDE_KERNEL) return 0;

  const u32 threads_sav = device_param->kernel_threads;

  const u32 kernel_power_full = autotune_hardware_power (hashcat_ctx, device_param, threads) * accel;

  const u32 kernel_power = autotune_kernel_power (hashcat_ctx, kernel_power_full);

  device_param->kernel_threads = threads;

  double msec = 0;

  run_kernel (hashcat_ctx, device_param, KERN_RUN_1, 0, kernel_power, true, 0, true);

  msec += get_avg_exec_time (device_param, 1);

  run_kernel (hashcat_ctx, device_param, KERN_RUN_3, 0, kernel_power, true, 0, true);

  msec += get_avg_exec_time (device_param, 1);

  device_param->kernel_threads = threads_sav;

  return msec;
}

// How much work one launch of the loop kernel is a chunk of. A hash that states none runs once.
//
// For a slow hash that is the iteration count, and the batch runs ceil(salt_iter / loops) times.
// A fast hash has no iteration count and salt_iter is left at zero by every fast module, so
// reading it here put work at 1 for all of them and the launch count came out as 1 whatever the
// loop count was. What divides into chunks for a fast hash is the amplifier: innerloop_step is
// kernel_loops and innerloop_cnt is the rule, combinator or mask count, so the launch runs
// ceil(innerloop_cnt / loops) times over one resident candidate buffer. Same shape, different
// numerator.

static u64 autotune_loop_work (hashcat_ctx_t *hashcat_ctx)
{
  const hashes_t     *hashes     = hashcat_ctx->hashes;
  const hashconfig_t *hashconfig = hashcat_ctx->hashconfig;

  u64 work = 1;

  if (hashconfig->attack_exec == ATTACK_EXEC_OUTSIDE_KERNEL)
  {
    if (hashes->salts_buf != NULL)
    {
      const u32 salt_iter = hashes->salts_buf[0].salt_iter;

      // The loop phase runs itself once per salt repeat, which is the p of scrypt and the like, so
      // the work is that many times the iteration count. This term counted the iterations only, so
      // a mode with a p above 1 was sized against a fraction of the work it does.

      const u32 salt_repeats = hashes->salts_buf[0].salt_repeats;

      if (salt_iter > 0) work = (u64) salt_iter * (salt_repeats + 1);
    }
  }
  else
  {
    const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

    u64 innerloop_cnt = 0;

    if      (user_options_extra->attack_kern == ATTACK_KERN_STRAIGHT) innerloop_cnt = hashcat_ctx->straight_ctx->kernel_rules_cnt;
    else if (user_options_extra->attack_kern == ATTACK_KERN_COMBI)    innerloop_cnt = hashcat_ctx->combinator_ctx->combs_cnt;
    else if (user_options_extra->attack_kern == ATTACK_KERN_BF)       innerloop_cnt = hashcat_ctx->mask_ctx->bfs_cnt;

    // The device engine has no amplifier of its own to chunk: a base word becomes its whole cell in
    // one launch whatever the loop count, which is why the loop count is pinned for it. Applying the
    // rules inside the engine gives it the straight attack's amplifier, and then the ruleset is what
    // the launch is a chunk of, exactly as it is for -a 0.
    //
    // Left at 1 the model reads every loop count as one launch, so raising it cannot pay for itself
    // in the launch count and the fit buys accel with the budget instead, which leaves the loop axis
    // running past the last rule and the launch far below the one the same ruleset gets in -a 0.

    else if (user_options_extra->attack_kern == ATTACK_KERN_PCFG)
    {
      if (hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE].global_ctx.dev_rules == true) innerloop_cnt = hashcat_ctx->straight_ctx->kernel_rules_cnt;
    }

    if (innerloop_cnt > 0) work = innerloop_cnt;
  }

  return work;
}

// Cut the iterations into equal chunks where that is free.
//
// The loop count is a chunk size: the iterations are cut into ceil(W / loops) launches, and any
// launch that is short still pays a full load and save of the tmps. A chunk size that divides W
// exactly avoids the short one, and it is worth taking only when it does not buy that with an extra
// launch. Snapping down to the nearest divisor without that check is a loss, not a gain: on 5000
// iterations a budget of 971 needs 6 launches, and the nearest divisor of 625 needs 8.
//
// The divisors that matter are the odd part of W times a power of two. W a power of two gives an
// odd part of 1, so every power-of-two chunk already divides it. The crypt family, where W is 1000
// or 5000, gives 125, and chunking on 125, 250, 500 or 1000 keeps every launch the same length
// where a power of two leaves a ragged tail.
//
// Among the divisors that keep the launch count, the smallest is taken. All of them cost the same
// number of launches, and the shortest one holds the device for the least time per launch.

static u32 autotune2_align_loops (const u32 loops, const u32 work, const u32 loops_min)
{
  // Work that fits in a single launch has nothing to divide. Every chunk length keeps that one
  // launch, so the search below answers the shortest of them, which is 1.

  if (work <= 1) return loops;

  if (loops == 0) return loops;

  const u32 launches = (work + loops - 1) / loops;

  if (launches == 0) return loops;

  // the shortest chunk that still fits in the same number of launches

  const u32 floor_loops = (work + launches - 1) / launches;

  const u32 odd = smallest_repeat_double (work);

  for (u32 c = odd; c <= loops; c *= 2)
  {
    if (c < loops_min) continue;
    if (c < floor_loops) continue;
    if ((work % c) != 0) continue;

    return c;
  }

  return loops;
}

// Put the second loop's input into the state an attack leaves it in.
//
// backend.c runs INIT2 once after the first loop finishes and before the second one starts, and
// LOOP2 reads what INIT2 wrote. Autotune has never run INIT2, so timing LOOP2 without it would
// measure a kernel reading whatever the first loop happened to leave in tmps. That is the same
// reason the pws buffer is filled with varying lengths before any of this begins: a probe has to
// run on the data the real launch sees, or it is not measuring the launch.

static void autotune2_run_init2 (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u32 accel, const u32 threads)
{
  const hashconfig_t *hashconfig = hashcat_ctx->hashconfig;

  if ((hashconfig->kern_bits & KERN_BIT_INIT2) == 0) return;

  const u32 threads_sav = device_param->kernel_threads;

  const u32 kernel_power_full = autotune_hardware_power (hashcat_ctx, device_param, threads) * accel;

  const u32 kernel_power = autotune_kernel_power (hashcat_ctx, kernel_power_full);

  device_param->kernel_threads = threads;

  run_kernel (hashcat_ctx, device_param, KERN_RUN_INIT2, 0, kernel_power, false, 0, true);

  if (hashconfig->kern_bits & KERN_BIT_LOOP2_PREPARE)
  {
    run_kernel_loop_prepare (hashcat_ctx, device_param, KERN_RUN_LOOP2P, 0, kernel_power, hashcat_ctx->hashes->salts_buf[0].salt_iter2, device_param->kernel_loops_max, true);
  }

  device_param->kernel_threads = threads_sav;
}

// The same for the third loop, which reads what INIT3 wrote, which in turn reads what the second
// loop left. So this chains through the second loop's setup rather than repeating it.

static void autotune2_run_init3 (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u32 accel, const u32 threads)
{
  const hashconfig_t *hashconfig = hashcat_ctx->hashconfig;

  if ((hashconfig->kern_bits & KERN_BIT_INIT3) == 0) return;

  autotune2_run_init2 (hashcat_ctx, device_param, accel, threads);

  const u32 threads_sav = device_param->kernel_threads;

  const u32 kernel_power_full = autotune_hardware_power (hashcat_ctx, device_param, threads) * accel;

  const u32 kernel_power = autotune_kernel_power (hashcat_ctx, kernel_power_full);

  device_param->kernel_threads = threads;

  run_kernel (hashcat_ctx, device_param, KERN_RUN_INIT3, 0, kernel_power, false, 0, true);

  if (hashconfig->kern_bits & KERN_BIT_LOOP3_PREPARE)
  {
    run_kernel_loop_prepare (hashcat_ctx, device_param, KERN_RUN_LOOP3P, 0, kernel_power, hashcat_ctx->hashes->salts_buf[0].salt_iter3, device_param->kernel_loops_max, true);
  }

  device_param->kernel_threads = threads_sav;
}

// Time one launch of the second loop. Same shape as try_run, but naming the kernel rather than
// asking find_tuning_function, which only ever answers with the first loop.

static double autotune2_loop2_msec (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u32 accel, const u32 loops, const u32 threads)
{
  device_param->kernel_param.loop_pos = 0;
  device_param->kernel_param.loop_cnt = loops;
  device_param->kernel_param.il_cnt   = loops;

  const u32 kernel_power_full = autotune_hardware_power (hashcat_ctx, device_param, threads) * accel;

  const u32 kernel_power = autotune_kernel_power (hashcat_ctx, kernel_power_full);

  const u32 threads_sav = device_param->kernel_threads;

  device_param->kernel_threads = threads;

  run_kernel (hashcat_ctx, device_param, KERN_RUN_LOOP2, 0, kernel_power, true, 0, true);

  device_param->kernel_threads = threads_sav;

  const double msec = get_avg_exec_time (device_param, 1);

  return msec;
}

// And the third loop. This is the second one again with the kernel changed, and so is the fit that
// consumes it below. Three near-copies of one model is worth collapsing into a shared fitter, but
// that is a change to this file's arithmetic and belongs in its own commit with its own before and
// after on a loop2 mode, not inside the commit that adds the slot.

static double autotune2_loop3_msec (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u32 accel, const u32 loops, const u32 threads)
{
  device_param->kernel_param.loop_pos = 0;
  device_param->kernel_param.loop_cnt = loops;
  device_param->kernel_param.il_cnt   = loops;

  const u32 kernel_power_full = autotune_hardware_power (hashcat_ctx, device_param, threads) * accel;

  const u32 kernel_power = autotune_kernel_power (hashcat_ctx, kernel_power_full);

  const u32 threads_sav = device_param->kernel_threads;

  device_param->kernel_threads = threads;

  run_kernel (hashcat_ctx, device_param, KERN_RUN_LOOP3, 0, kernel_power, true, 0, true);

  device_param->kernel_threads = threads_sav;

  const double msec = get_avg_exec_time (device_param, 1);

  return msec;
}

// The walk over accel grows by half a step at a time. On its own it steps over the largest accel the
// device allows, from 711 straight past 1024, so that one was never tried. The last step is shortened
// to land on it.

static u32 autotune2_next_accel (const u32 accel, const u32 accel_max)
{
  const u32 step = (accel < 4) ? 1 : (accel / 2);

  if (accel >= accel_max) return accel + step;

  const u32 next = MIN (accel + step, accel_max);

  return next;
}

// Choose accel and loops from a model rather than by walking towards the answer.
//
//   msec_loop  = A + accel * (F + loops * P)
//   throughput = accel / (I + (W / loops) * msec_loop)
//
// F and P come from two runs of the loop kernel at one accel and two loop counts. W is how many
// iterations one candidate needs, which the hash states. I is measured above. Everything after that
// is arithmetic, so the split is chosen without launching anything more.
//
// Fitted against nine configurations of -m 1800 that all cost the same time, the expression is
// within 0.4 percent through accel 5 and drifts to 6 percent by accel 16. Nothing holds the walk back
// from the far end any more, so a large accel answer carries that drift. It is trusted where
// the frugal answers live.

static void autotune2_solve (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u32 accel_min, const u32 accel_max, const u32 loops_min, const u32 loops_max, const u32 threads, const double target_msec, u32 *out_accel, u32 *out_loops)
{
  const hashes_t     *hashes     = hashcat_ctx->hashes;
  const hashconfig_t *hashconfig = hashcat_ctx->hashconfig;

  const bool verbose = (getenv ("HASHCAT_AUTOTUNE2_VERBOSE") != NULL);

  *out_accel = accel_min;
  *out_loops = loops_min;

  if ((accel_min == accel_max) && (loops_min == loops_max)) return;

  // A wide bridge unit is not fitted by the model below. It scores every accel and loop pair with
  // the same product alike and takes the larger accel, which on such a unit is the shortest chunk
  // and the most start and finish costs.

  if (autotune_wide_unit (hashcat_ctx, device_param) == true)
  {
    *out_loops = autotune_wide_loops (hashcat_ctx, loops_min, loops_max);
    *out_accel = autotune_wide_accel (hashcat_ctx, device_param, *out_loops, threads, accel_min, accel_max, target_msec);

    return;
  }

  // Cost of one launch, as three numbers rather than two.
  //
  //   msec = A + accel * (F + loops * P)
  //
  // P is what one loop iteration costs a unit of accel and F what a unit of accel costs whatever the
  // loop count, and those two were all the model used to carry. A is the part that does not shrink
  // when accel does: a launch too small to fill the device pays for the fill whatever it carries.
  //
  // Leaving A out is not a small error, it is the one that decided the answer. Without it the cost is
  // a line through the origin, so throughput works out as accel / (I + c * accel), which flattens as
  // soon as c * accel passes I. Every accel then scores within a couple of percent of every other
  // one, so which wins is decided by rounding rather than by the device, and a starved launch can be
  // reported as the best one. Measured
  // on m33400 that is 14397 H/s read as 278.
  //
  // Three points give all three numbers. Two loop counts at one accel give P, and a second accel at
  // the lower loop count gives F and A. The low point has to be genuinely low: fitted from accel 4
  // and accel 16, both already wide enough to fill the card, A came back as 0.348 ms when the real
  // penalty was far larger. So the low point is accel_min and the high one is four times it.

  const u32 a_lo = accel_min;

  u32 a_cal = MIN (MAX (a_lo * 4, 4), accel_max);

  // How long a probe has to run before it is a measurement. The floor is what a timer can resolve at
  // all, but the scale that decides whether a fit is useful is the budget it is fitted against: one
  // millisecond carries a slope on a CPU, while against a 96 ms target it reads a corner of the curve
  // that the answer never visits, and the loop cost fitted there comes out too low to hold the launch
  // inside the budget.

  const double probe_msec = MAX (AUTOTUNE2_PROBE_MSEC, target_msec / 16.0);

  u32 l_cal = loops_min * 8;

  if (l_cal > loops_max) l_cal = loops_max;

  // Both loop counts are measured at the calibration accel, and the accel axis is then measured at
  // the HIGHER of the two. Sampling the accel axis at loops_min instead reads nothing: at the lowest
  // loop count the kernel barely runs and the launch is all overhead, so accel 1 and accel 4 came back
  // 0.052 ms and 0.054 ms apart on m33400, which is noise and not a slope. Fitted from those the
  // intercept is meaningless and the loop cost comes out negative. At the higher loop count the kernel
  // is doing the work it will do in the attack, and the two accels separate properly.
  //
  // Eight times loops_min is not always that point. A mode whose loops_min is 1 calibrates at 8 loops
  // while its answer runs at 999 or more, and there the two accels land inside the timer's resolution:
  // 0.207 ms against 0.207 ms on m14800, 0.331 against 0.342 on m33400, 0.002 against 0.004 on a CPU
  // device. Every one of those fits the per-accel cost negative, which throws the intercept away and
  // leaves the origin form that scores every accel alike, so the walk returns accel_min and the
  // launch is starved. So climb the calibration loop count until the probe is long enough to carry a
  // slope, stopping at loops_max or once the probe is already worth a launch of its own.

  double t_cal = try_run_times (hashcat_ctx, device_param, a_cal, l_cal, threads, 2);

  while ((t_cal < probe_msec) && (l_cal < loops_max) && (t_cal < target_msec))
  {
    l_cal = MIN (l_cal * 4, loops_max);

    t_cal = try_run_times (hashcat_ctx, device_param, a_cal, l_cal, threads, 2);
  }

  // The accel axis needs the same treatment and for the same reason. Four units of accel does not
  // load a large GPU: m33400 on an RTX 2080 Ti reads 1.323 ms at accel 1 against 1.339 ms at accel 4,
  // because neither launch has filled the card, while the accel that mode actually wants is in the
  // hundreds. A slope fitted across two points that both sit in the latency bound region is noise, so
  // climb the high point until the two separate by something a timer can see.

  double t_acc = try_run_times (hashcat_ctx, device_param, a_lo, l_cal, threads, 2);

  while (((t_cal - t_acc) < probe_msec) && (a_cal < accel_max) && (t_cal < target_msec))
  {
    a_cal = MIN (a_cal * 4, accel_max);

    t_cal = try_run_times (hashcat_ctx, device_param, a_cal, l_cal, threads, 2);
  }

  const double t_lo_min = try_run_times (hashcat_ctx, device_param, a_cal, loops_min, threads, 2);

  double per_loop = 0;

  if (l_cal > loops_min)
  {
    const double slope = (t_cal - t_lo_min) / ((double) a_cal * (double) (l_cal - loops_min));

    if (slope > 0) per_loop = slope;
  }

  double per_accel = 0;
  double base_msec = 0;

  // Whether the axis separated is decided by per_unit, not by the sign of what the split leaves in F.
  // per_unit is the whole cost of one unit of accel and is what the two probes actually measured. F is
  // only that cost with the loop part taken back out, so when the loop part accounts for nearly all of
  // it, F lands a rounding error below zero while the fit itself is sound. Treating that as a failure
  // threw away a measured intercept of 1.293 ms on m33400 and left the origin form in its place.

  bool accel_fit = false;

  if (a_cal > a_lo)
  {
    const double per_unit = (t_cal - t_acc) / (double) (a_cal - a_lo);

    if (per_unit > 0)
    {
      per_accel = per_unit - ((double) l_cal * per_loop);
      base_msec = t_cal - ((double) a_cal * per_unit);

      accel_fit = true;
    }

    if (verbose == true) event_log_info (hashcat_ctx, "AT2 fit L=%u A=%u t(%u)=%.3f t(%u)=%.3f -> A=%.3f F=%.5f P=%.5f", l_cal, a_cal, a_lo, t_acc, a_cal, t_cal, base_msec, per_accel, per_loop);
  }

  // The accel axis gave nothing usable, so the origin form is all there is to fall back to. That form
  // scores every accel within a couple of percent of every other one, so the answer it gives is close
  // to arbitrary. The walk still takes the highest rate it finds, and only an exact tie leaves it at
  // accel_min. Nothing here can recover a fit that carries no accel information.

  if (accel_fit == false)
  {
    per_accel = (t_cal / (double) a_cal) - ((double) l_cal * per_loop);
    base_msec = 0;
  }

  if (per_accel < 0) per_accel = 0;
  if (base_msec < 0) base_msec = 0;

  const double fixed_msec = autotune2_fixed_msec (hashcat_ctx, device_param, a_cal, threads);

  const double work = (double) autotune_loop_work (hashcat_ctx);

  // The second loop takes its chunk from the same kernel_loops as the first, so the budget has to
  // hold for whichever of the two is slower, and the total has to count both. Only the first loop
  // was ever measured, which is why a mode whose work sits in the second one was sized from a
  // kernel that is not the one doing the work.

  double work2      = 0;
  double per_accel2 = 0;
  double per_loop2  = 0;
  double base_msec2 = 0;

  if (hashconfig->kern_bits & KERN_BIT_LOOP2)
  {
    if (hashes->salts_buf != NULL) work2 = (double) hashes->salts_buf[0].salt_iter2 * (double) (hashes->salts_buf[0].salt_repeats + 1);

    if (work2 > 0)
    {
      autotune2_run_init2 (hashcat_ctx, device_param, a_cal, threads);

      const double u_lo_min = autotune2_loop2_msec (hashcat_ctx, device_param, a_cal, loops_min, threads);

      double u_cal = u_lo_min;

      if (l_cal > loops_min)
      {
        u_cal = autotune2_loop2_msec (hashcat_ctx, device_param, a_cal, l_cal, threads);

        const double slope2 = (u_cal - u_lo_min) / ((double) a_cal * (double) (l_cal - loops_min));

        if (slope2 > 0) per_loop2 = slope2;
      }

      // The second loop is a launch like any other and pays the same fill cost, so it is fitted the
      // same way rather than being assumed to pass through the origin.

      if (a_cal > a_lo)
      {
        const double u_acc = autotune2_loop2_msec (hashcat_ctx, device_param, a_lo, l_cal, threads);

        const double per_unit2 = (u_cal - u_acc) / (double) (a_cal - a_lo);

        if (per_unit2 > 0)
        {
          per_accel2 = per_unit2 - ((double) l_cal * per_loop2);
          base_msec2 = u_cal - ((double) a_cal * per_unit2);
        }
      }

      if (per_accel2 <= 0)
      {
        per_accel2 = (u_cal / (double) a_cal) - ((double) l_cal * per_loop2);
        base_msec2 = 0;
      }

      if (per_accel2 < 0) per_accel2 = 0;
      if (base_msec2 < 0) base_msec2 = 0;

      if (verbose == true) event_log_info (hashcat_ctx, "AT2 loop2 A=%.3f F=%.5f P=%.5f W2=%.0f", base_msec2, per_accel2, per_loop2, work2);
    }
  }

  // The third loop, fitted the same way again. A mode that chains three derivations, as Android FDE
  // with a hardware bound key does, has a third of its work here and would otherwise be sized from
  // the first loop alone.

  double work3      = 0;
  double per_accel3 = 0;
  double per_loop3  = 0;
  double base_msec3 = 0;

  if (hashconfig->kern_bits & KERN_BIT_LOOP3)
  {
    if (hashes->salts_buf != NULL) work3 = (double) hashes->salts_buf[0].salt_iter3 * (double) (hashes->salts_buf[0].salt_repeats + 1);

    if (work3 > 0)
    {
      autotune2_run_init3 (hashcat_ctx, device_param, a_cal, threads);

      const double u_lo_min = autotune2_loop3_msec (hashcat_ctx, device_param, a_cal, loops_min, threads);

      double u_cal = u_lo_min;

      if (l_cal > loops_min)
      {
        u_cal = autotune2_loop3_msec (hashcat_ctx, device_param, a_cal, l_cal, threads);

        const double slope3 = (u_cal - u_lo_min) / ((double) a_cal * (double) (l_cal - loops_min));

        if (slope3 > 0) per_loop3 = slope3;
      }

      if (a_cal > a_lo)
      {
        const double u_acc = autotune2_loop3_msec (hashcat_ctx, device_param, a_lo, l_cal, threads);

        const double per_unit3 = (u_cal - u_acc) / (double) (a_cal - a_lo);

        if (per_unit3 > 0)
        {
          per_accel3 = per_unit3 - ((double) l_cal * per_loop3);
          base_msec3 = u_cal - ((double) a_cal * per_unit3);
        }
      }

      if (per_accel3 <= 0)
      {
        per_accel3 = (u_cal / (double) a_cal) - ((double) l_cal * per_loop3);
        base_msec3 = 0;
      }

      if (per_accel3 < 0) per_accel3 = 0;
      if (base_msec3 < 0) base_msec3 = 0;

      if (verbose == true) event_log_info (hashcat_ctx, "AT2 loop3 A=%.3f F=%.5f P=%.5f W3=%.0f", base_msec3, per_accel3, per_loop3, work3);
    }
  }

  double best_rate  = 0;
  u32    best_accel = accel_min;
  u32    best_loops = loops_min;

  for (u32 accel = MAX (accel_min, 1); accel <= accel_max; accel = autotune2_next_accel (accel, accel_max))
  {
    u32 loops = loops_max;

    if (per_loop > 0)
    {
      const double room = ((target_msec - base_msec) / (double) accel) - per_accel;

      if (room <= 0) break;

      double fit = room / per_loop;

      if (fit < (double) loops_min) break;
      if (fit > (double) loops_max) fit = (double) loops_max;

      if (per_loop2 > 0)
      {
        const double room2 = ((target_msec - base_msec2) / (double) accel) - per_accel2;

        if (room2 <= 0) break;

        const double fit2 = room2 / per_loop2;

        if (fit2 < fit) fit = fit2;

        if (fit < (double) loops_min) break;
      }

      if (per_loop3 > 0)
      {
        const double room3 = ((target_msec - base_msec3) / (double) accel) - per_accel3;

        if (room3 <= 0) break;

        const double fit3 = room3 / per_loop3;

        if (fit3 < fit) fit = fit3;

        if (fit < (double) loops_min) break;
      }

      loops = (u32) fit;

      loops = autotune2_align_loops (loops, (u32) work, loops_min);
    }

    const double msec_loop = base_msec + ((double) accel * (per_accel + ((double) loops * per_loop)));

    if (msec_loop > target_msec) continue;

    const double msec_loop2 = (work2 > 0) ? (base_msec2 + ((double) accel * (per_accel2 + ((double) loops * per_loop2)))) : 0;

    if (msec_loop2 > target_msec) continue;

    const double msec_loop3 = (work3 > 0) ? (base_msec3 + ((double) accel * (per_accel3 + ((double) loops * per_loop3)))) : 0;

    if (msec_loop3 > target_msec) continue;

    double total = fixed_msec + ((work / (double) loops) * msec_loop);

    if (work2 > 0) total += (work2 / (double) loops) * msec_loop2;
    if (work3 > 0) total += (work3 / (double) loops) * msec_loop3;

    if (total <= 0) continue;

    const double rate = (double) accel / total;

    if (verbose == true)
    {
      event_log_info (hashcat_ctx, "AT2 accel=%u loops=%u loop_msec=%.3f total=%.3f rate=%.5f", accel, loops, msec_loop, total, rate);
    }

    // Candidates are walked from the smallest accel upward, and a tie goes to the larger launch.
    //
    // The tie is the normal case rather than a rare one. The intercept A is fitted as the difference
    // of two nearly equal numbers and on a fast hash those agree to a fraction of a percent. Measured
    // on m2811 over 12 identical runs, t(1) moved between 0.613 and 0.633 ms while A moved between
    // -0.019 and +0.003, so its sign is decided by jitter. A negative fit is clamped to zero, and at
    // zero the rate is mathematically constant in accel, because loops is chosen to fill the budget
    // and that pins accel * loops. Every candidate then scores alike.
    //
    // Keeping the smaller launch on that tie answered accel 1 in 9 of those 12 runs and ran 5 times
    // slower than the tuner this replaced, while the single run whose A landed positive chose accel
    // 141 and matched it. Taking the larger is also what the device wants: the cost a wider launch
    // saves is paid outside the kernel try_run times, so where the probe sees no difference there is
    // still one.

    // The device engine applying the rules itself used to take the loop count ahead of the rate here,
    // on the grounds that a launch walks each base word's cell from its first candidate and a shorter
    // chunk of the ruleset repeats that walk rather than halving the launch. The loop count is not a
    // free axis though: it is chosen above to fill the launch budget, so it is largest at the smallest
    // accel. Preferring it is therefore a choice of accel 1, which is the case this band exists to
    // avoid.

    const bool take = (rate > (best_rate * 0.98));

    // Outside the test, so that a tie is measured against the best rate the walk has seen rather than
    // against the last one it took. It changes nothing for the band above, where a rate that raises the
    // best is always inside it.

    if (rate > best_rate) best_rate = rate;

    if (take == true)
    {
      best_accel = accel;
      best_loops = loops;
    }
  }

  *out_accel = best_accel;
  *out_loops = best_loops;

  if (verbose == true)
  {
    event_log_info (hashcat_ctx, "AT2 A=%.3f F=%.5f P=%.5f I=%.3f W=%.0f -> accel=%u loops=%u threads=%u", base_msec, per_accel, per_loop, fixed_msec, work, *out_accel, *out_loops, threads);
  }
}

// A bridge that knows what its hardware costs per launch sizes a unit itself, the way a module sizes a
// device from its tuning db block, and nothing is then launched to measure the unit.
//
// What the user gives with -n or -u wins, so the bridge is only asked when neither was given. Its
// answer is clamped into the bounds the device was sized for: the buffers behind a launch were
// allocated for kernel_accel_max, and a larger launch writes past them. The thread count is pinned to
// the one a wide unit gets from autotune anyway, which needs no launch either, so that every bound is
// fixed and the fixed path below is the one taken.

static bool autotune_bridge_fixed (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const double target_msec, u32 *accel_min, u32 *accel_max, u32 *loops_min, u32 *loops_max, u32 *threads_min, u32 *threads_max)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->kernel_accel_chgd == true) return false;
  if (user_options->kernel_loops_chgd == true) return false;

  if (bridge_active (hashcat_ctx, device_param->bridge_link_device) == false) return false;

  u32 accel = 0;
  u32 loops = 0;

  if (bridge_unit_tuning (hashcat_ctx, device_param->bridge_link_device, target_msec, &accel, &loops) == false) return false;

  accel = MIN (MAX (accel, *accel_min), *accel_max);
  loops = MIN (MAX (loops, *loops_min), *loops_max);

  const u32 threads = autotune2_threads_max (device_param, *threads_min, *threads_max);

  *accel_min   = accel;
  *accel_max   = accel;
  *loops_min   = loops;
  *loops_max   = loops;
  *threads_min = threads;
  *threads_max = threads;

  if (getenv ("HASHCAT_AUTOTUNE2_VERBOSE") != NULL)
  {
    event_log_info (hashcat_ctx, "AT2 bridge #%02u accel=%u loops=%u threads=%u, fixed by the bridge", device_param->device_id + 1, accel, loops, threads);
  }

  return true;
}

// Autotune v3 takes the three settings one after the other, each from what the device does.
//
// Threads come first: the smallest whole number of waves per workgroup that still lets a compute
// unit hold as many of this kernel's threads as it can have resident. CUDA and HIP answer that with
// their occupancy query, which counts the kernel's registers and shared memory. OpenCL and Metal have
// no query, and a small group is taken instead.
//
// Loops come second: as many as the module allows, as long as a launch at the minimum parallelism
// stays inside the target time. The more candidates a work item carries, the fewer work items it
// takes to hide latency, and setup done once per work item or per workgroup, such as loading a table
// into shared memory, is spread over more candidates.
//
// Accel comes last. One wave of resident workgroups hides the device's latency, and the minimum
// parallelism is AUTOTUNE3_WAVES of them, so the last wave's tail stays small. From there accel
// fills the launch up to the target time, in whole waves once the device is full.
//
// No probe is launched that can run past the target. Each one is sized from the launch before it,
// starting from the fewest loops at the lowest accel. A slow kernel probed at the module's largest
// loops can run for seconds, long enough to trip a driver watchdog.

#define AUTOTUNE3_THREADS_NOQUERY 64
#define AUTOTUNE3_WAVES            4

// The grid accel is rounded to once the device is full, counted in waves. A single wave is under one
// percent of a full launch on a large device, about as much as a card's clock changes between cold
// and hot, so a grid that narrow lets a repeated command answer two ways.

#define AUTOTUNE3_GRID_WAVES 16

static u32 autotune3_slot (hashcat_ctx_t *hashcat_ctx, const hc_device_param_t *device_param)
{
  const hashconfig_t *hashconfig = hashcat_ctx->hashconfig;

  if (hashconfig->attack_exec == ATTACK_EXEC_OUTSIDE_KERNEL) return HC_DEV_KERN_2;

  if (is_opti_kernel_no_pcfg (hashcat_ctx) == true) return run_kernel_slot (hashcat_ctx, device_param, KERN_RUN_1);

  return HC_DEV_KERN_4;
}

static u32 autotune3_blocks (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u32 slot, const u32 threads)
{
  const hashconfig_t *hashconfig = hashcat_ctx->hashconfig;

  const u64 dynamic_shared_mem = (hashconfig->opts_type & OPTS_TYPE_DYNAMIC_SHARED) ? device_param->kernel_dynamic_local_mem_size[slot] : 0;

  int blocks = 0;

  if ((device_param->is_cuda == true) && (device_param->cuda_function[slot] != NULL))
  {
    if (hc_cuOccupancyMaxActiveBlocksPerMultiprocessor (hashcat_ctx, &blocks, device_param->cuda_function[slot], (int) threads, (size_t) dynamic_shared_mem) == -1) blocks = 0;
  }

  if ((device_param->is_hip == true) && (device_param->hip_function[slot] != NULL))
  {
    if (hc_hipModuleOccupancyMaxActiveBlocksPerMultiprocessor (hashcat_ctx, &blocks, device_param->hip_function[slot], (int) threads, (size_t) dynamic_shared_mem) == -1) blocks = 0;
  }

  const u32 result = (blocks > 0) ? (u32) blocks : 0;

  return result;
}

// Answers the thread count, and in wave_accel how many of those workgroups one compute unit holds,
// which is one full wave. It stays 0 where nothing can be asked.

static u32 autotune3_threads (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u32 slot, const u32 threads_min, const u32 threads_max, u32 *wave_accel)
{
  wave_accel[0] = 0;

  const bool query = (device_param->is_cuda == true) || (device_param->is_hip == true);

  if (threads_min >= threads_max)
  {
    if (query == true) wave_accel[0] = autotune3_blocks (hashcat_ctx, device_param, slot, threads_min);

    return threads_min;
  }

  const u32 wave = (device_param->device_preferred_wgs_multiple > 0) ? device_param->device_preferred_wgs_multiple : 32;

  u32 hi = threads_max;

  if (device_param->kernel_wgs[slot] > 0) hi = MIN (hi, device_param->kernel_wgs[slot]);

  if (query == true)
  {
    // Among the sizes that reach the most resident threads, the smallest is taken. A module sets
    // OPTS_TYPE_MAXIMUM_THREADS when its kernel does better with fewer and larger workgroups: one that
    // fills a table in shared memory once per workgroup, as the DES, CRC64 and Lotus modes do, or one
    // whose workgroups live so briefly that starting them is what costs, as the MurmurHash modes do.
    // Shared memory alone does not decide it: as a general rule it gains on those and loses on
    // others, BitLocker among them.

    const hashconfig_t *hashconfig = hashcat_ctx->hashconfig;

    const bool larger = ((hashconfig->opts_type & OPTS_TYPE_MAXIMUM_THREADS) != 0);

    u32 best_resident = 0;
    u32 best_threads  = 0;
    u32 best_blocks   = 0;

    for (u32 threads = wave; threads <= hi; threads += wave)
    {
      if (threads < threads_min) continue;

      const u32 blocks = autotune3_blocks (hashcat_ctx, device_param, slot, threads);

      const u32 resident = blocks * threads;

      if (resident < best_resident) continue;

      if ((resident == best_resident) && (larger == false)) continue;

      best_resident = resident;
      best_threads  = threads;
      best_blocks   = blocks;
    }

    if (best_threads > 0)
    {
      wave_accel[0] = best_blocks;

      return best_threads;
    }
  }

  u32 threads = CEILDIV (MAX (AUTOTUNE3_THREADS_NOQUERY, wave), wave) * wave;

  threads = MAX (threads, threads_min);
  threads = MIN (threads, hi);
  threads = MAX (threads, 1);

  return threads;
}

// A mode with a second loop stage runs the same loop count through both of them, and the second can
// cost more per iteration. 15910's loop2 ran 145-184 ms launches where its first stage was tuned to
// 92. So every stage the mode has is timed, and the slowest one decides.

static double autotune3_time (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u32 accel, const u32 loops, const u32 threads)
{
  const hashconfig_t *hashconfig = hashcat_ctx->hashconfig;

  double msec = try_run_times (hashcat_ctx, device_param, accel, loops, threads, 2);

  if ((hashconfig->attack_exec == ATTACK_EXEC_OUTSIDE_KERNEL) && (hashconfig->kern_bits & KERN_BIT_LOOP2))
  {
    const double msec2 = try_run_times_kern (hashcat_ctx, device_param, KERN_RUN_LOOP2, accel, loops, threads, 2);

    msec = MAX (msec, msec2);
  }

  if ((hashconfig->attack_exec == ATTACK_EXEC_OUTSIDE_KERNEL) && (hashconfig->kern_bits & KERN_BIT_LOOP3))
  {
    const double msec3 = try_run_times_kern (hashcat_ctx, device_param, KERN_RUN_LOOP3, accel, loops, threads, 2);

    msec = MAX (msec, msec3);
  }

  return msec;
}

// Grows accel or loops from a measured launch toward goal_msec.
//
// A launch costs a fixed part plus a part that follows its work, so k times the work takes at most k
// times as long. Each step takes the factor that would reach the goal if all of the time followed
// the work, which can only fall short of it. The fixed part makes every step land a little short,
// and the next one closes most of what is left.

#define AUTOTUNE3_GROW_MARGIN 0.97
#define AUTOTUNE3_GROW_STEP   64

static u32 autotune3_grow (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const bool grow_loops, const u32 accel, const u32 loops, const u32 threads, const u32 limit, const double goal_msec, double *msec)
{
  u32 value = (grow_loops == true) ? loops : accel;

  u32 ceiling = limit;

  for (u32 i = 0; i < 8; i++)
  {
    if (value >= ceiling) break;
    if (msec[0] <= 0)     break;

    // A step of under 3 percent is not worth a probe.

    const double factor = MIN ((goal_msec * AUTOTUNE3_GROW_MARGIN) / msec[0], (double) AUTOTUNE3_GROW_STEP);

    if (factor < 1.03) break;

    const double next_d = (double) value * factor;

    const u32 next = (next_d >= (double) ceiling) ? ceiling : (u32) next_d;

    if (next <= value) break;

    const u32 accel_next = (grow_loops == true) ? accel : next;
    const u32 loops_next = (grow_loops == true) ? next  : loops;

    const double msec_next = autotune3_time (hashcat_ctx, device_param, accel_next, loops_next, threads);

    // A kernel whose time grows faster than its work lands here, typically from a launch too small
    // to fill the device. The next probe is taken where the line through the two measured launches
    // meets the goal, rather than ending the search: 10100 on an RX 7900 XTX stopped at accel 4 and
    // 2 ms launches, where accel 176 runs in 89 ms.

    if (msec_next > goal_msec)
    {
      const double fit = ((goal_msec * AUTOTUNE3_GROW_MARGIN) - msec[0]) / (msec_next - msec[0]);

      const u32 below = value + (u32) ((double) (next - value) * MAX (fit, 0.0));

      ceiling = MIN (below, next - 1);

      continue;
    }

    value   = next;
    msec[0] = msec_next;
  }

  return value;
}

// Spreads the iterations evenly over the launches the loop count needs anyway. The number of
// launches stays the same, and every launch of a batch runs the same length instead of ending in a
// short one.

static u32 autotune3_align_loops (hashcat_ctx_t *hashcat_ctx, const u32 loops, const u32 loops_min)
{
  const u64 work = autotune_loop_work (hashcat_ctx);

  if (work <= 1) return loops;
  if (loops == 0) return loops;

  const u64 launches = CEILDIV (work, (u64) loops);

  const u64 even = CEILDIV (work, launches);

  const u32 result = (u32) MAX (even, (u64) loops_min);

  return result;
}

static void autotune3 (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u32 accel_min, const u32 accel_max, const u32 loops_min, const u32 loops_max, const u32 threads_min, const u32 threads_max, const double target_msec, u32 *out_accel, u32 *out_loops, u32 *out_threads)
{
  const bool verbose = (getenv ("HASHCAT_AUTOTUNE2_VERBOSE") != NULL);

  const u32 slot = autotune3_slot (hashcat_ctx, device_param);

  u32 wave_accel = 0;

  const u32 threads_tuned = autotune3_threads (hashcat_ctx, device_param, slot, threads_min, threads_max, &wave_accel);

  // Without an occupancy answer the wave is measured: it ends where doubling the launch starts to
  // double its time. The probe carries as many loops as a launch of a quarter of the target allows.

  if (wave_accel == 0)
  {
    u32 accel = accel_min;

    double msec = autotune3_time (hashcat_ctx, device_param, accel, loops_min, threads_tuned);

    const u32 loops = autotune3_grow (hashcat_ctx, device_param, true, accel, loops_min, threads_tuned, loops_max, target_msec / 4, &msec);

    while (accel < accel_max)
    {
      if ((msec * 2) > target_msec) break;

      const u32 next = MIN (accel * 2, accel_max);

      const double msec_next = autotune3_time (hashcat_ctx, device_param, next, loops, threads_tuned);

      if (msec_next > target_msec) break;
      if (msec_next >= (msec * 1.8)) break;

      accel = next;
      msec  = msec_next;
    }

    wave_accel = accel;
  }

  wave_accel = MAX (wave_accel, accel_min);
  wave_accel = MIN (wave_accel, accel_max);

  const u32 accel_tail = MIN (wave_accel * AUTOTUNE3_WAVES, accel_max);

  // The minimum parallelism goes in first, at the fewest loops, and then the loops grow as far as the
  // module allows, or until the launch reaches the target. The more candidates a work item carries,
  // the fewer work items it takes to hide latency. The waves stay at that minimum, because one wave
  // makes the launch a single round that lasts as long as its slowest workgroup: on 19500, one wave
  // at 987 loops ran 10 percent slower than four waves at the same work.

  u32 threads = threads_tuned;

  u32 loops = loops_min;

  double msec = autotune3_time (hashcat_ctx, device_param, accel_min, loops, threads);

  u32 accel = autotune3_grow (hashcat_ctx, device_param, false, accel_min, loops, threads, accel_tail, target_msec, &msec);

  loops = autotune3_grow (hashcat_ctx, device_param, true, accel, loops, threads, loops_max, target_msec, &msec);

  const u32 loops_even = autotune3_align_loops (hashcat_ctx, loops, loops_min);

  if (loops_even != loops)
  {
    loops = loops_even;

    msec = autotune3_time (hashcat_ctx, device_param, accel, loops, threads);
  }

  // From here accel fills the launch up to the target. The device buffers are sized for the
  // module's largest thread count times its largest accel, so a smaller workgroup leaves room for
  // proportionally more accel and the thread count can stay low. A module with an extra buffer sizes
  // that per accel alone, and a launch whose work items do not follow the thread count, or that runs
  // on a bridge, does not get that room. Those keep the plain limit and grow the workgroup instead,
  // as long as a compute unit holds as many threads as before.

  const hashconfig_t *hashconfig = hashcat_ctx->hashconfig;

  const bool room = (device_param->extra_buffer_size == 0) && ((hashconfig->opts_type & OPTS_TYPE_THREAD_MULTI_DISABLE) == 0) && (hashconfig->bridge_type == BRIDGE_TYPE_NONE);

  // An accel that -n or a tuning db row fixed, with accel_min equal to accel_max, takes no room and
  // stays as it is. 23700's row asks for accel 6, which runs 11 ms launches at 64 threads, and the
  // room took it to 128 ms launches at 54 percent of its speed.

  const bool accel_fixed = (accel_min == accel_max);

  u32 accel_hi = accel_max;

  if ((room == true) && (accel_fixed == false) && (threads < threads_max))
  {
    const u64 hi = ((u64) accel_max * (u64) threads_max) / (u64) threads;

    accel_hi = (u32) MIN (hi, (u64) 0x7fffffff);
  }

  accel = autotune3_grow (hashcat_ctx, device_param, false, accel, loops, threads, accel_hi, target_msec, &msec);

  const bool at_limit = (accel >= accel_hi);

  // Accel rounds to that grid rather than to single waves, and to the nearer of the two grid points,
  // so the launch stays within half a grid of what was measured. On an RTX 4090 at hash-mode 0 the
  // fit lands on 1780 on a cold card and 1767 on a hot one, which are 128 and 127 waves of 14, and
  // both round to the same place. What the grid costs is launch duration rather than speed: the rate
  // is flat to 0.2 percent from 32 waves to 128. A launch with no room for a coarse grid keeps the
  // single wave one below, and so does one that stopped at its ceiling rather than at the target,
  // because an accel that is already pinned repeats on its own and rounding it down only shortens
  // the launch: 740 under OpenCL on the same card, where the grid would have taken 736.

  const u32 grid = wave_accel * AUTOTUNE3_GRID_WAVES;

  if ((at_limit == false) && (wave_accel > 1) && (accel >= (grid * 2)) && ((accel % grid) != 0))
  {
    const u32 accel_down = (accel / grid) * grid;

    const u32 accel_up = accel_down + grid;

    const double msec_up = (msec * (double) accel_up) / (double) accel;

    const bool nearer_up = ((accel - accel_down) >= (accel_up - accel));

    const bool fits_up = ((accel_up <= accel_hi) && (msec_up <= target_msec));

    accel = ((nearer_up == true) && (fits_up == true)) ? accel_up : accel_down;

    msec = autotune3_time (hashcat_ctx, device_param, accel, loops, threads);

    // Rounding up moves the launch at most half a grid past what was measured, and the extrapolation
    // above only has to hold over that. Where it does not, the launch runs past the target, so the
    // grid point below is taken instead.

    if ((msec > target_msec) && (accel != accel_down))
    {
      accel = accel_down;

      msec = autotune3_time (hashcat_ctx, device_param, accel, loops, threads);
    }
  }

  // Once the device is full, a launch that ends in part of a wave leaves compute units idle while
  // that part runs. The whole waves above are taken when they still fit the target, and otherwise
  // the launch ends at the whole waves below. A launch the grid above has already rounded is a whole
  // number of waves and passes through.

  if ((wave_accel > 1) && (accel > wave_accel) && ((accel % wave_accel) != 0))
  {
    const u32 accel_up = CEILDIV (accel, wave_accel) * wave_accel;

    const double msec_up = (msec * (double) accel_up) / (double) accel;

    const u32 accel_down = (accel / wave_accel) * wave_accel;

    accel = ((accel_up <= accel_hi) && (msec_up <= target_msec)) ? accel_up : accel_down;

    msec = autotune3_time (hashcat_ctx, device_param, accel, loops, threads);

    if ((msec > target_msec) && (accel != accel_down))
    {
      accel = accel_down;

      msec = autotune3_time (hashcat_ctx, device_param, accel, loops, threads);
    }
  }

  const u32 resident = wave_accel * threads_tuned;

  u32 threads_hi = threads_max;

  if (device_param->kernel_wgs[slot] > 0) threads_hi = MIN (threads_hi, device_param->kernel_wgs[slot]);

  while ((room == false) && (at_limit == true) && ((threads * 2) <= threads_hi))
  {
    if ((msec * 2) > target_msec) break;

    if ((device_param->is_cuda == true) || (device_param->is_hip == true))
    {
      if ((autotune3_blocks (hashcat_ctx, device_param, slot, threads * 2) * threads * 2) < resident) break;
    }

    const double msec_next = autotune3_time (hashcat_ctx, device_param, accel, loops, threads * 2);

    if (msec_next > target_msec) break;

    threads = threads * 2;
    msec    = msec_next;
  }

  if (verbose == true) event_log_info (hashcat_ctx, "AT3 threads=%u wave=%u loops=%u accel=%u msec=%.3f", threads, wave_accel, loops, accel, msec);

  out_accel[0]   = accel;
  out_loops[0]   = loops;
  out_threads[0] = threads;
}

// A module that can run its kernels in more than one way lists the ways in module_tune_variants (),
// each with the kernel_accel it runs at and the loop launches one candidate costs in it. Each way is
// timed on one launch of the loop kernel, all of them in turn, and the ways within
// AUTOTUNE_VARIANT_CLOSE of the fastest once more, so that a clock still rising after the self-test
// favours none of them. The fastest wins, unless another one within AUTOTUNE_VARIANT_SLACK of it holds
// at most AUTOTUNE_VARIANT_FEWER of its candidates, which fills the device from a shorter wordlist and
// loses less to the last launch of an attack. A count only a few percent smaller does neither, and the
// timings cannot rank two such neighbours: on an RX 7900 XTX mode 8900 took 5760 candidates over 5928
// that way and ran 2 percent slower.
//
// Before that, every way runs once at AUTOTUNE_VARIANT_PROBE times fewer loop iterations, and a way
// below AUTOTUNE_VARIANT_DROP of the best of those is not timed further. A module can list ways that
// are far from the best on a given device, and whole launches of those would only lengthen the start.
//
// Nor does the first round need whole launches. A way whose launch the probe puts above
// AUTOTUNE_VARIANT_LONG milliseconds runs it with fewer loop iterations, as many as take about that
// long but at least one in AUTOTUNE_VARIANT_CUT, and keeps its probe where the probe already ran
// that long. Fewer iterations read slow, by 7.4 percent at most at a quarter of them on an RTX 4090
// and an RX 7900 XTX, and the second round still times every way within AUTOTUNE_VARIANT_CLOSE of the
// fastest on a whole launch. On an RX 7900 XTX mode 24000 spent 9 of its 14 seconds of autotune on
// whole launches of ways at most 0.83 as fast as the one it picked.
//
// The loop kernel runs on the states the init kernel computes from the fake words, as in a real run.
// What the self-test leaves behind is mostly zeros, and a kernel that takes its memory accesses from
// its state can then walk a path no real run takes.

#define AUTOTUNE_VARIANT_SLACK 0.02
#define AUTOTUNE_VARIANT_FEWER 0.90
#define AUTOTUNE_VARIANT_CLOSE 0.90
#define AUTOTUNE_VARIANT_PROBE 16
#define AUTOTUNE_VARIANT_DROP  0.50
#define AUTOTUNE_VARIANT_LONG  100
#define AUTOTUNE_VARIANT_CUT   4

// Candidates per millisecond of a whole run, from the time of one loop launch. The count is the one
// the launch held, which an association attack trims to the number of salts whatever kernel_accel
// asks for.

static double autotune_variant_rate (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const tune_variant_t *variant, const u32 kernel_threads, const double msec)
{
  const u32 kernel_power = autotune_kernel_power (hashcat_ctx, autotune_hardware_power (hashcat_ctx, device_param, kernel_threads) * variant->kernel_accel);

  const double msec_run = msec * variant->loop_launches;

  const double rate = (msec_run > 0) ? (kernel_power / msec_run) : 0;

  return rate;
}

static int autotune_variants (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u32 kernel_loops, const u32 kernel_threads, const u32 kernel_threads_max, const u32 kernel_power_max, u32 *kernel_accel, bool *kernel_accel_timed)
{
  const hashconfig_t         *hashconfig         = hashcat_ctx->hashconfig;
  const hashes_t             *hashes             = hashcat_ctx->hashes;
  const module_ctx_t         *module_ctx         = hashcat_ctx->module_ctx;
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  if (module_ctx->module_tune_variants == MODULE_DEFAULT) return 0;

  tune_variant_t variants[TUNE_VARIANTS_MAX];

  memset (variants, 0, sizeof (variants));

  const u32 variants_cnt = module_ctx->module_tune_variants (hashconfig, user_options, user_options_extra, hashes, device_param, variants, TUNE_VARIANTS_MAX);

  if (variants_cnt == 0) return 0;

  // One way needs no timing, but its count still has to be the one that runs. backend.c sets the
  // way from variants[0] and leaves the count at the tuning-db pin, while the buffers were sized for
  // the list. Where the pin is more than the list holds, launching it writes past the parts. The
  // warmup below still runs, because nothing has been timed.

  if (variants_cnt == 1)
  {
    *kernel_accel = variants[0].kernel_accel;

    return 0;
  }

  // The loop kernel of the first phase the variants govern is what gets timed, and the init kernels
  // up to that phase run first so that it starts from the state they hand it.

  const u32 loop_phases = variants[0].loop_phases;

  u32 kern_run_loop = KERN_RUN_2;

  if ((loop_phases & 1) == 0)
  {
    kern_run_loop = ((loop_phases & 2) != 0) ? KERN_RUN_LOOP2 : KERN_RUN_LOOP3;
  }

  const u32 kernel_threads_sav = device_param->kernel_threads;

  device_param->kernel_threads = MIN (device_param->kernel_wgs[run_kernel_slot (hashcat_ctx, device_param, KERN_RUN_1)], kernel_threads_max);

  int rc_init = run_kernel (hashcat_ctx, device_param, KERN_RUN_1, 0, kernel_power_max, false, 0, true);

  if ((rc_init == 0) && (kern_run_loop != KERN_RUN_2) && ((hashconfig->kern_bits & KERN_BIT_INIT2) != 0))
  {
    device_param->kernel_threads = MIN (device_param->kernel_wgs[HC_DEV_KERN_INIT2], kernel_threads_max);

    rc_init = run_kernel (hashcat_ctx, device_param, KERN_RUN_INIT2, 0, kernel_power_max, false, 0, true);
  }

  if ((rc_init == 0) && (kern_run_loop == KERN_RUN_LOOP3) && ((hashconfig->kern_bits & KERN_BIT_INIT3) != 0))
  {
    device_param->kernel_threads = MIN (device_param->kernel_wgs[HC_DEV_KERN_INIT3], kernel_threads_max);

    rc_init = run_kernel (hashcat_ctx, device_param, KERN_RUN_INIT3, 0, kernel_power_max, false, 0, true);
  }

  device_param->kernel_threads = kernel_threads_sav;

  if (rc_init == -1) return -1;

  const u32 module_tune_sav = device_param->kernel_param.module_tune;
  const u32 loop_phases_sav = device_param->kernel_loop_phases;
  const u32 loop_lanes_sav  = device_param->kernel_loop_lanes;

  // A launch runs no more than loop_iters iterations, whatever kernel_loops asks. scrypt runs the
  // lesser of N and 2048, so at N=512 a launch of 2048 loops does 512 and a probe of 128 does a
  // quarter of the launch, not a sixteenth.

  const u32 kernel_loops_eff = (variants[0].loop_iters > 0) ? MIN (kernel_loops, variants[0].loop_iters) : kernel_loops;

  const u32 kernel_loops_probe = MAX (kernel_loops_eff / AUTOTUNE_VARIANT_PROBE, 1);

  const double probe_scale = (double) kernel_loops_eff / kernel_loops_probe;

  double rate_probe[TUNE_VARIANTS_MAX];
  double msec_probe[TUNE_VARIANTS_MAX];

  double rate_probe_best = 0;

  for (u32 i = 0; i < variants_cnt; i++)
  {
    device_param->kernel_param.module_tune = variants[i].module_tune;
    device_param->kernel_loop_phases       = variants[i].loop_phases;
    device_param->kernel_loop_lanes        = variants[i].loop_lanes;

    msec_probe[i] = try_run_kern (hashcat_ctx, device_param, kern_run_loop, variants[i].kernel_accel, kernel_loops_probe, kernel_threads);

    rate_probe[i] = autotune_variant_rate (hashcat_ctx, device_param, &variants[i], kernel_threads, msec_probe[i] * probe_scale);

    rate_probe_best = MAX (rate_probe_best, rate_probe[i]);

    // run_kernel () puts an untimed launch before every autotune timing, which here would double the
    // whole pass. The first probe keeps it for the kernel's first launch, and from then on the loop
    // kernel runs back to back.

    device_param->at_warm = true;
  }

  bool keep[TUNE_VARIANTS_MAX];

  for (u32 i = 0; i < variants_cnt; i++) keep[i] = (rate_probe[i] >= (rate_probe_best * AUTOTUNE_VARIANT_DROP));

  double rate[TUNE_VARIANTS_MAX];

  double rate_best = 0;

  const u32 kernel_loops_cut = MAX (kernel_loops_eff / AUTOTUNE_VARIANT_CUT, 1);

  for (u32 round = 0; round < 2; round++)
  {
    const double rate_close = rate_best * AUTOTUNE_VARIANT_CLOSE;

    for (u32 i = 0; i < variants_cnt; i++)
    {
      if (keep[i] == false) continue;

      if ((round == 1) && (rate[i] < rate_close)) continue;

      device_param->kernel_param.module_tune = variants[i].module_tune;
      device_param->kernel_loop_phases       = variants[i].loop_phases;
      device_param->kernel_loop_lanes        = variants[i].loop_lanes;

      u32 kernel_loops_run = kernel_loops_eff;

      const double msec_full = msec_probe[i] * probe_scale;

      if ((round == 0) && (msec_full > AUTOTUNE_VARIANT_LONG))
      {
        if (msec_probe[i] >= AUTOTUNE_VARIANT_LONG)
        {
          rate[i] = rate_probe[i];

          rate_best = MAX (rate_best, rate[i]);

          continue;
        }

        const u32 kernel_loops_long = (u32) (kernel_loops_eff * (AUTOTUNE_VARIANT_LONG / msec_full));

        kernel_loops_run = MAX (kernel_loops_long, kernel_loops_cut);
      }

      const double exec_msec = try_run_kern (hashcat_ctx, device_param, kern_run_loop, variants[i].kernel_accel, kernel_loops_run, kernel_threads);

      const double exec_rate = autotune_variant_rate (hashcat_ctx, device_param, &variants[i], kernel_threads, exec_msec * ((double) kernel_loops_eff / kernel_loops_run));

      rate[i] = (round == 0) ? exec_rate : MAX (rate[i], exec_rate);

      rate_best = MAX (rate_best, rate[i]);
    }
  }

  device_param->kernel_param.module_tune = module_tune_sav;
  device_param->kernel_loop_phases       = loop_phases_sav;
  device_param->kernel_loop_lanes        = loop_lanes_sav;

  device_param->at_warm = false;

  u32 best = 0;

  for (u32 i = 0; i < variants_cnt; i++)
  {
    if (keep[i] == false) rate[i] = 0;

    if (rate[i] > rate[best]) best = i;
  }

  // A launch that failed to time leaves the way backend.c set, which is the first one. The count has to
  // be the one listed with it, for the same reason as with a single way above.

  if (rate[best] == 0)
  {
    *kernel_accel = variants[0].kernel_accel;

    return 0;
  }

  u32 pick = best;

  for (u32 i = 0; i < variants_cnt; i++)
  {
    if (rate[i] < (rate[best] * (1.0 - AUTOTUNE_VARIANT_SLACK))) continue;

    if ((i != best) && (variants[i].kernel_accel > (variants[best].kernel_accel * AUTOTUNE_VARIANT_FEWER))) continue;

    if (variants[i].kernel_accel > variants[pick].kernel_accel) continue;

    if ((variants[i].kernel_accel == variants[pick].kernel_accel) && (rate[i] <= rate[pick])) continue;

    pick = i;
  }

  device_param->kernel_param.module_tune = variants[pick].module_tune;
  device_param->kernel_loop_phases       = variants[pick].loop_phases;
  device_param->kernel_loop_lanes        = variants[pick].loop_lanes;

  *kernel_accel = variants[pick].kernel_accel;

  *kernel_accel_timed = true;

  return 0;
}

// A device that sweeps tests many salts in one launch, see module_salt_sweep (). A launch over every
// live salt of a long list then runs past the target even at the smallest accel and loops. On an RTX
// 4090, 2811 took 900 ms a launch at a million salts. At three million its smallest launch passed the
// watchdog limit checked below, and the device was skipped. So autotune times its launches over a
// group of the live salts, and salt_sweep_launch () starts the attack with that group.
//
// The group holds as many salts as the smallest launch tests in a 64th of the target, which leaves the
// search room to grow accel and loops. It grows from SWEEP_GROUP_FIRST, each step sized from the launch
// before it, at the thread count autotune3 () starts from. A list whose smallest launch fits that time
// keeps all its live salts in one group, as before. With -n, -u and -T all given nothing else is tuned,
// and the group fills the target itself.

#define AUTOTUNE_SWEEP_ROOM 64

static void autotune_sweep_group (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u32 accel_min, const u32 accel_max, const u32 loops_min, const u32 loops_max, const u32 threads_min, const u32 threads_max, const double target_msec)
{
  const bool fixed = (accel_min == accel_max) && (loops_min == loops_max) && (threads_min == threads_max);

  const double goal_msec = (fixed == true) ? target_msec : target_msec / AUTOTUNE_SWEEP_ROOM;

  u32 wave_accel = 0;

  const u32 threads = (fixed == true) ? threads_min : autotune3_threads (hashcat_ctx, device_param, autotune3_slot (hashcat_ctx, device_param), threads_min, threads_max, &wave_accel);

  const u32 live_cnt = device_param->sweep_live_cnt;

  u32 group_cnt = MIN (live_cnt, SWEEP_GROUP_FIRST);

  for (u32 i = 0; i < 8; i++)
  {
    if (group_cnt >= live_cnt) break;

    device_param->kernel_param.salts_cnt = group_cnt;

    const double msec = try_run (hashcat_ctx, device_param, accel_min, loops_min, threads);

    if (msec <= 0) break;

    const double factor = MIN ((goal_msec * AUTOTUNE3_GROW_MARGIN) / msec, (double) AUTOTUNE3_GROW_STEP);

    if (factor < 1.03) break;

    const double next_d = (double) group_cnt * factor;

    group_cnt = (next_d >= (double) live_cnt) ? live_cnt : (u32) next_d;
  }

  device_param->kernel_param.salts_cnt = group_cnt;

  device_param->sweep_group_tuned = group_cnt;
  device_param->sweep_group_cnt   = group_cnt;
  device_param->sweep_group_work  = 0;
}

// An attack launches a fast hash once for each salt, and the launch tests every digest of that salt. How
// long it takes can differ from salt to salt. A kernel that compares the digests one by one, as 38400
// does in a mask attack, runs longer the more of them there are. A kernel that hashes the salt runs
// longer the larger it is, and 51000, whose salt is a whole keystore, sorts the largest to the front.
//
// So autotune times the first live salt against the one with the most digests, and keeps the slower one
// for all of its launches. No other salt takes longer in those modes. The two are compared on a launch
// of a quarter of the target, where the fixed part of a launch does not hide the difference.
//
// A device that sweeps has a group of salts instead, see autotune_sweep_group (). A slow hash reads the
// digests in its comp kernel, whose launch is not the one tuned here.

static void autotune_use_salt (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u32 salt_pos)
{
  const salt_t *salt_buf = &hashcat_ctx->hashes->salts_buf[salt_pos];

  device_param->kernel_param.salt_pos_host       = salt_pos;
  device_param->kernel_param.digests_cnt         = salt_buf->digests_cnt;
  device_param->kernel_param.digests_offset_host = salt_buf->digests_offset;
}

static void autotune_pick_salt (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u32 accel_min, const u32 accel_max, const u32 loops_min, const u32 loops_max, const u32 threads_min, const u32 threads_max, const double target_msec)
{
  const hashconfig_t *hashconfig = hashcat_ctx->hashconfig;

  if (hashconfig->attack_exec != ATTACK_EXEC_INSIDE_KERNEL) return;

  const hashes_t *hashes = hashcat_ctx->hashes;

  const u32 salts_cnt = hashes->salts_cnt;

  u32 salt_first = 0;

  while ((salt_first < salts_cnt) && (hashes->salts_shown[salt_first] == 1)) salt_first++;

  if (salt_first == salts_cnt) return;

  u32 salt_most = salt_first;

  for (u32 salt_pos = salt_first + 1; salt_pos < salts_cnt; salt_pos++)
  {
    if (hashes->salts_shown[salt_pos] == 1) continue;

    if (hashes->salts_buf[salt_pos].digests_cnt > hashes->salts_buf[salt_most].digests_cnt) salt_most = salt_pos;
  }

  autotune_use_salt (hashcat_ctx, device_param, salt_most);

  if (salt_first == salt_most) return;

  // With -n, -u and -T all given nothing is tuned, so there is nothing to size either.

  if ((accel_min == accel_max) && (loops_min == loops_max) && (threads_min == threads_max)) return;

  u32 wave_accel = 0;

  const u32 threads = autotune3_threads (hashcat_ctx, device_param, autotune3_slot (hashcat_ctx, device_param), threads_min, threads_max, &wave_accel);

  u32 accel = accel_min;
  u32 loops = loops_min;

  u32 salt_slow = salt_most;

  for (u32 i = 0; i < 8; i++)
  {
    autotune_use_salt (hashcat_ctx, device_param, salt_first);

    const double msec_first = try_run_times (hashcat_ctx, device_param, accel, loops, threads, 2);

    autotune_use_salt (hashcat_ctx, device_param, salt_most);

    const double msec_most = try_run_times (hashcat_ctx, device_param, accel, loops, threads, 2);

    salt_slow = (msec_first > msec_most) ? salt_first : salt_most;

    const double msec = MAX (msec_first, msec_most);

    if (msec <= 0) break;

    const double factor = MIN (((target_msec / 4) * AUTOTUNE3_GROW_MARGIN) / msec, (double) AUTOTUNE3_GROW_STEP);

    if (factor < 1.03) break;

    if (loops < loops_max)
    {
      loops = (u32) MIN (ceil ((double) loops * factor), (double) loops_max);
    }
    else if (accel < accel_max)
    {
      accel = (u32) MIN (ceil ((double) accel * factor), (double) accel_max);
    }
    else
    {
      break;
    }
  }

  autotune_use_salt (hashcat_ctx, device_param, salt_slow);
}

static int autotune (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param)
{
  const hashconfig_t   *hashconfig   = hashcat_ctx->hashconfig;
  const backend_ctx_t  *backend_ctx  = hashcat_ctx->backend_ctx;
  const module_ctx_t   *module_ctx   = hashcat_ctx->module_ctx;
  const straight_ctx_t *straight_ctx = hashcat_ctx->straight_ctx;
  const user_options_t *user_options = hashcat_ctx->user_options;

  // see BRIDGE_TARGET_MSEC_SCALE above
  const double target_msec = (hashconfig->bridge_type & BRIDGE_TYPE_REPLACE_LOOP)
                           ? backend_ctx->target_msec * BRIDGE_TARGET_MSEC_SCALE
                           : backend_ctx->target_msec;

  u32 kernel_accel_min = device_param->kernel_accel_min;
  u32 kernel_accel_max = device_param->kernel_accel_max;

  u32 kernel_loops_min = device_param->kernel_loops_min;
  u32 kernel_loops_max = device_param->kernel_loops_max;

  u32 kernel_threads_max = device_param->kernel_threads_max;

  u32 kernel_threads_min = device_param->kernel_threads_min;

  // The device engine's lanes own positions inside one cell's rectangle, so the work per work item does not
  // change with the group size and the search's efficiency measure, exec time over thread count, has
  // nothing to reward. It settles on one wave per group, and one wave per group measures a third
  // slower than two.

  if (hashcat_ctx->user_options_extra->attack_kern == ATTACK_KERN_PCFG)
  {
    const u32 two_waves = device_param->device_preferred_wgs_multiple * 2;

    if ((two_waves > kernel_threads_min) && (two_waves <= kernel_threads_max)) kernel_threads_min = two_waves;

    // The kernel keeps one odometer per work item in shared memory, sized for a group of this many.
    // A larger group would walk off the end of it.

    if (kernel_threads_max > PCFG_DEV_GROUP) kernel_threads_max = PCFG_DEV_GROUP;

    // A cell's work items are handed out in whole waves and one descriptor is shared by a wave, so a
    // group has to be a whole number of waves or two of its threads land in different cells holding
    // the same descriptor. Every device measured picks 32 or 64 here anyway; this is what says so.

    if (kernel_threads_max > PCFG_DEV_WARP) kernel_threads_max -= (kernel_threads_max % PCFG_DEV_WARP);
    if (kernel_threads_min > PCFG_DEV_WARP) kernel_threads_min -= (kernel_threads_min % PCFG_DEV_WARP);

    if (kernel_threads_min > kernel_threads_max) kernel_threads_min = kernel_threads_max;

    // And the probe has to be given cells, or it measures one candidate per base word where the real
    // launch walks thousands, maxes the accel out and leaves every launch after it far past the
    // target. pcfg_seed_cells () explains what that costs.

    if (pcfg_seed_cells (hashcat_ctx, device_param) == -1) return -1;
  }

  /*
  printf ("starting autotune with: %d %d %d %d %d %d\n",
  kernel_accel_min,
  kernel_accel_max,
  kernel_loops_min,
  kernel_loops_max,
  kernel_threads_min,
  kernel_threads_max);
  */

  const bool bridge_fixed = autotune_bridge_fixed (hashcat_ctx, device_param, target_msec, &kernel_accel_min, &kernel_accel_max, &kernel_loops_min, &kernel_loops_max, &kernel_threads_min, &kernel_threads_max);

  // stores the minimum values
  // they could be used if the autotune fails and user specify --force

  if (user_options->force == true)
  {
    u32 kernel_accel_force = kernel_accel_min;

    // backend.c set the first way a module lists, and that way's buffers are only sized for its count

    if (module_ctx->module_tune_variants != MODULE_DEFAULT)
    {
      tune_variant_t variants[TUNE_VARIANTS_MAX];

      const u32 variants_cnt = module_ctx->module_tune_variants (hashconfig, user_options, hashcat_ctx->user_options_extra, hashcat_ctx->hashes, device_param, variants, TUNE_VARIANTS_MAX);

      if (variants_cnt > 0) kernel_accel_force = MIN (kernel_accel_force, variants[0].kernel_accel);
    }

    device_param->kernel_accel   = kernel_accel_force;
    device_param->kernel_loops   = kernel_loops_min;
    device_param->kernel_threads = kernel_threads_min;
    device_param->hardware_power = autotune_hardware_power (hashcat_ctx, device_param, kernel_threads_min);
    device_param->kernel_power   = device_param->hardware_power * kernel_accel_force;
  }

  // start engine

  u32 kernel_accel = kernel_accel_min;
  u32 kernel_loops = kernel_loops_min;
  u32 kernel_threads = kernel_threads_min;

  // for the threads we take as initial value what we receive from the runtime
  // but is only to start with something, we will fine tune this value as soon as we have our workload specified
  // this thread limiting is also performed inside run_kernel() so we need to redo it here, too

  /*
  u32 kernel_wgs = 0;

  if (hashconfig->attack_exec == ATTACK_EXEC_INSIDE_KERNEL)
  {
    if (is_opti_kernel_no_pcfg (hashcat_ctx) == true)
    {
      kernel_wgs = device_param->kernel_wgs[HC_DEV_KERN_1];
    }
    else
    {
      kernel_wgs = device_param->kernel_wgs[HC_DEV_KERN_4];
    }
  }
  else
  {
    kernel_wgs = device_param->kernel_wgs[HC_DEV_KERN_2];
  }

  u32 kernel_threads = kernel_threads_max;

  if ((kernel_wgs >= kernel_threads_min) && (kernel_wgs <= kernel_threads_max))
  {
    kernel_threads = kernel_wgs;
  }

  // having a value power of 2 makes it easier to divide


  const u32 kernel_threads_p2 = previous_power_of_two (kernel_threads);

  if ((kernel_threads_p2 >= kernel_threads_min) && (kernel_threads_p2 <= kernel_threads_max))
  {
    kernel_threads = kernel_threads_p2;
  }
  */

  // Both branches below launch kernels, so the fake words go in before either one. A launch reads
  // whatever the pws buffer holds, and the self test leaves it zeroed. The branch below is not only
  // the fixed -n -u one its comment describes: an association attack lands there too.

  const u32 hardware_power_max = autotune_hardware_power (hashcat_ctx, device_param, kernel_threads_max);

  const u32 kernel_power_max = autotune_kernel_power (hashcat_ctx, hardware_power_max * kernel_accel_max);

  device_param->at_rc = -2;

  if (run_kernel_atinit (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_PWS_BUF], kernel_power_max) == -1) return -1;

  // Every launch below runs over the group, see autotune_sweep_group (), or over one salt, see
  // autotune_pick_salt ().

  if (device_param->salt_sweep == true)
  {
    autotune_sweep_group (hashcat_ctx, device_param, kernel_accel_min, kernel_accel_max, kernel_loops_min, kernel_loops_max, kernel_threads_min, kernel_threads_max, target_msec);
  }
  else
  {
    autotune_pick_salt (hashcat_ctx, device_param, kernel_accel_min, kernel_accel_max, kernel_loops_min, kernel_loops_max, kernel_threads_min, kernel_threads_max, target_msec);
  }

  // A module that lists the ways it can run decides kernel_accel by timing them, see
  // autotune_variants (). From there it is tuned as if -n had been given.

  device_param->at_rc = -7;

  u32  variant_accel = 0;
  bool variant_timed = false;

  if (autotune_variants (hashcat_ctx, device_param, kernel_loops, kernel_threads, kernel_threads_max, kernel_power_max, &variant_accel, &variant_timed) == -1) return -1;

  if (variant_accel > 0)
  {
    kernel_accel_min = variant_accel;
    kernel_accel_max = variant_accel;

    kernel_accel = variant_accel;

    // what --force falls back to if autotune fails from here has to be the way picked

    if (user_options->force == true)
    {
      device_param->kernel_accel = variant_accel;
      device_param->kernel_power = device_param->hardware_power * variant_accel;
    }
  }

  // in this case the user specified a fixed -n and -u on the commandline
  // no way to tune anything
  // but we need to run a few caching rounds

  if ((kernel_threads_min == kernel_threads_max) && (kernel_accel_min == kernel_accel_max) && (kernel_loops_min == kernel_loops_max))
  {
    #if defined (DEBUG)

    // don't do any autotune in debug mode in this case
    // we're probably during kernel development

    #else

    // A unit the bridge sized is not warmed up either. Its launches go to the bridge's hardware, which
    // has no kernel cache to fill, and at a high iteration count each of the four is a full launch.
    // Nor is a way autotune_variants () timed: it has just run the loop kernel in that way. A way it
    // adopted without timing, which is the single way case, still needs the warmup.

    if ((hashconfig->warmup_disable == false) && (bridge_fixed == false) && (variant_timed == false))
    {
      try_run (hashcat_ctx, device_param, kernel_accel, kernel_loops, kernel_threads);
      try_run (hashcat_ctx, device_param, kernel_accel, kernel_loops, kernel_threads);
      try_run (hashcat_ctx, device_param, kernel_accel, kernel_loops, kernel_threads);
      try_run (hashcat_ctx, device_param, kernel_accel, kernel_loops, kernel_threads);
    }

    #endif
  }
  else
  {
    // from here it's clear we are allowed to autotune

    if (user_options->slow_candidates == true)
    {
    }
    else
    {
      if (hashconfig->attack_exec == ATTACK_EXEC_INSIDE_KERNEL)
      {
        if (straight_ctx->kernel_rules_cnt > 1)
        {
          device_param->at_rc = -3;

          if (device_param->is_cuda == true)
          {
            if (hc_cuMemcpyDtoD (hashcat_ctx, device_param->d_buf[HC_DEV_BUF_RULES_C].cuda, device_param->d_buf[HC_DEV_BUF_RULES].cuda, MIN (kernel_loops_max, KERNEL_RULES) * sizeof (kernel_rule_t)) == -1) return -1;
          }

          if (device_param->is_hip == true)
          {
            if (hc_hipMemcpyDtoD (hashcat_ctx, device_param->d_buf[HC_DEV_BUF_RULES_C].hip, device_param->d_buf[HC_DEV_BUF_RULES].hip, MIN (kernel_loops_max, KERNEL_RULES) * sizeof (kernel_rule_t)) == -1) return -1;
          }

          #if defined (__APPLE__)
          if (device_param->is_metal == true)
          {
            if (hc_mtlMemcpyDtoD (hashcat_ctx, device_param, device_param->metal_command_queue, device_param->d_buf[HC_DEV_BUF_RULES_C].metal, 0, device_param->d_buf[HC_DEV_BUF_RULES].metal, 0, MIN (kernel_loops_max, KERNEL_RULES) * sizeof (kernel_rule_t)) == -1) return -1;
          }
          #endif

          if (device_param->is_opencl == true)
          {
            if (hc_clEnqueueCopyBuffer (hashcat_ctx, device_param->opencl_command_queue, device_param->d_buf[HC_DEV_BUF_RULES].opencl, device_param->d_buf[HC_DEV_BUF_RULES_C].opencl, 0, 0, MIN (kernel_loops_max, KERNEL_RULES) * sizeof (kernel_rule_t), 0, NULL, NULL) == -1) return -1;
          }
        }
      }
    }

    // we also need to initialize some values using kernels

    if (hashconfig->attack_exec == ATTACK_EXEC_INSIDE_KERNEL)
    {
      // nothing to do
    }
    else
    {
      const u32 kernel_threads_sav = device_param->kernel_threads;

      device_param->kernel_threads = MIN (device_param->kernel_wgs[run_kernel_slot (hashcat_ctx, device_param, KERN_RUN_1)], kernel_threads_max);

      run_kernel (hashcat_ctx, device_param, KERN_RUN_1, 0, kernel_power_max, false, 0, true);

      if (hashconfig->kern_bits & KERN_BIT_LOOP_PREPARE)
      {
        device_param->kernel_threads = MIN (device_param->kernel_wgs[HC_DEV_KERN_2P], kernel_threads_max);

        run_kernel_loop_prepare (hashcat_ctx, device_param, KERN_RUN_2P, 0, kernel_power_max, hashcat_ctx->hashes->salts_buf[0].salt_iter, kernel_loops_max, true);
      }

      // autotune v3 times the second and third loop stages as well, so they get the state the real
      // run hands them

      if (hashconfig->kern_bits & KERN_BIT_INIT2)
      {
        device_param->kernel_threads = MIN (device_param->kernel_wgs[HC_DEV_KERN_INIT2], kernel_threads_max);

        run_kernel (hashcat_ctx, device_param, KERN_RUN_INIT2, 0, kernel_power_max, false, 0, true);
      }

      if (hashconfig->kern_bits & KERN_BIT_LOOP2_PREPARE)
      {
        device_param->kernel_threads = MIN (device_param->kernel_wgs[HC_DEV_KERN_LOOP2P], kernel_threads_max);

        run_kernel_loop_prepare (hashcat_ctx, device_param, KERN_RUN_LOOP2P, 0, kernel_power_max, hashcat_ctx->hashes->salts_buf[0].salt_iter2, kernel_loops_max, true);
      }

      if (hashconfig->kern_bits & KERN_BIT_INIT3)
      {
        device_param->kernel_threads = MIN (device_param->kernel_wgs[HC_DEV_KERN_INIT3], kernel_threads_max);

        run_kernel (hashcat_ctx, device_param, KERN_RUN_INIT3, 0, kernel_power_max, false, 0, true);
      }

      if (hashconfig->kern_bits & KERN_BIT_LOOP3_PREPARE)
      {
        device_param->kernel_threads = MIN (device_param->kernel_wgs[HC_DEV_KERN_LOOP3P], kernel_threads_max);

        run_kernel_loop_prepare (hashcat_ctx, device_param, KERN_RUN_LOOP3P, 0, kernel_power_max, hashcat_ctx->hashes->salts_buf[0].salt_iter3, kernel_loops_max, true);
      }

      device_param->kernel_threads = kernel_threads_sav;
    }

    // Do a pre-autotune test run to find out if kernel runtime is above some TDR limit

    if (true)
    {
      const double exec_msec = try_run (hashcat_ctx, device_param, kernel_accel_min, kernel_loops_min, kernel_threads);

      // the TDR limit only applies when the timed unit is a compute kernel, because it is
      // the driver watchdog that reloads the driver when one runs too long. a bridge that
      // replaced the loop kernel never enters that queue, so the watchdog cannot fire and
      // a runtime above the limit is legitimate.

      const bool tdr_applies = (hashconfig->bridge_type & BRIDGE_TYPE_REPLACE_LOOP) ? false : true;

      if ((exec_msec > 2000) && (tdr_applies == true))
      {
        event_log_error (hashcat_ctx, "Kernel minimum runtime larger than default TDR");

        device_param->at_rc = -4;

        return -1;
      }
    }

    if (getenv ("PROBE_POINT") != NULL)
    {
      const u32 pa = (u32) atoi (getenv ("PROBE_A"));
      const u32 pl = (u32) atoi (getenv ("PROBE_L"));
      const u32 pt = (u32) atoi (getenv ("PROBE_T"));

      const double ms = try_run_times (hashcat_ctx, device_param, pa, pl, pt, 3);

      event_log_info (hashcat_ctx, "POINT accel=%u loops=%u threads=%u ms=%.4f", pa, pl, pt, ms);

      device_param->skipped = true;

      return 0;
    }

    // The model applies where the work is spread across init, loop and comp kernels, because there
    // the cost that decides the split is device side and try_run can see all of it. A hash that
    // computes inside a single kernel is fed by the host instead, and how many candidates a launch
    // should carry is then decided by work try_run cannot observe: it reuses a buffer that is
    // already resident, so the produce and transfer cost never appears. Measured, choosing accel
    // from device timings alone costs up to 83 percent on those, so they keep the search.

    // The thread count is the part of the model that stands on its own. It needs no launch at all:
    // it goes straight to the largest whole wave the kernel's register limit allows, where a search
    // walks up to that one wave at a time and spends a launch on every rung.

    // A bridge that replaced the loop and the device engine size their launches by rules of their
    // own and keep the previous search.

    const bool v3 = ((hashconfig->bridge_type & BRIDGE_TYPE_REPLACE_LOOP) == 0) && (hashcat_ctx->user_options_extra->attack_kern != ATTACK_KERN_PCFG);

    if (v3 == true)
    {
      autotune3 (hashcat_ctx, device_param, kernel_accel_min, kernel_accel_max, kernel_loops_min, kernel_loops_max, kernel_threads_min, kernel_threads_max, target_msec, &kernel_accel, &kernel_loops, &kernel_threads);
    }
    else
    {
      kernel_threads = autotune2_threads_max (device_param, kernel_threads_min, kernel_threads_max);

      // Solve once at the ceiling. That answer is not kept, it only fixes a launch size worth
      // comparing thread counts at: the walk below is meaningless at a launch the device never runs.

      autotune2_solve (hashcat_ctx, device_param, kernel_accel_min, kernel_accel_max, kernel_loops_min, kernel_loops_max, kernel_threads, target_msec, &kernel_accel, &kernel_loops);

      const u32 threads_walked = autotune2_threads_walk (hashcat_ctx, device_param, kernel_threads, kernel_threads_min, kernel_accel, kernel_accel_min, kernel_accel_max, kernel_loops);

      if (threads_walked != kernel_threads)
      {
        // A different workgroup size changes what a unit of accel and a loop iteration cost, so the
        // fit is redone rather than rescaled.

        u32 accel_walked = 0;
        u32 loops_walked = 0;

        autotune2_solve (hashcat_ctx, device_param, kernel_accel_min, kernel_accel_max, kernel_loops_min, kernel_loops_max, threads_walked, target_msec, &accel_walked, &loops_walked);

        // The walk compared thread counts at one launch size, and the fit above does not have to
        // land back on it. Measured on -m 29421, the walk correctly preferred 256 threads over 512
        // at equal kernel_power, and the fit then chose a launch a third the size and lost 7 percent
        // against the stock tuner. So the two finished answers are raced against each other and the
        // proxy only decides which challenger gets a run, never what ships.

        const double msec_hi = try_run_times (hashcat_ctx, device_param, kernel_accel, kernel_loops, kernel_threads, 2);
        const double msec_lo = try_run_times (hashcat_ctx, device_param, accel_walked, loops_walked, threads_walked, 2);

        const double work_hi = (double) kernel_threads * (double) kernel_accel * (double) kernel_loops;
        const double work_lo = (double) threads_walked * (double) accel_walked * (double) loops_walked;

        const double rate_hi = (msec_hi > 0) ? (work_hi / msec_hi) : 0;
        const double rate_lo = (msec_lo > 0) ? (work_lo / msec_lo) : 0;

        if (rate_lo > rate_hi)
        {
          kernel_threads = threads_walked;
          kernel_accel   = accel_walked;
          kernel_loops   = loops_walked;
        }
      }
    }
  }

  // reset them fake words
  // reset other buffers in case autotune cracked something

  device_param->at_rc = -5;

  if (run_kernel_bzero (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_PWS_BUF],       device_param->size_pws) == -1) return -1;
  if (run_kernel_bzero (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_PLAIN_BUFS],    device_param->size_plains) == -1) return -1;
  if (run_kernel_bzero (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_DIGESTS_SHOWN], device_param->size_shown) == -1) return -1;
  if (run_kernel_bzero (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_RESULT],        device_param->size_results) == -1) return -1;
  if (run_kernel_bzero (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_TMPS],          device_param->size_tmps) == -1) return -1;

  if (device_param->is_opencl == true)
  {
    device_param->at_rc = -6;

    if (hc_clFlush (hashcat_ctx, device_param->opencl_command_queue) == -1) return -1;
  }

  // reset timer

  device_param->exec_pos = 0;

  memset (device_param->exec_msec, 0, sizeof (device_param->exec_msec));

  memset (device_param->exec_us_prev,       0, sizeof (device_param->exec_us_prev));
  memset (device_param->exec_loops_prev,    0, sizeof (device_param->exec_loops_prev));
  memset (device_param->exec_us_prev_shape, 0, sizeof (device_param->exec_us_prev_shape));

  // store

  device_param->kernel_accel   = kernel_accel;
  device_param->kernel_loops   = kernel_loops;
  device_param->kernel_threads = kernel_threads;

  const u32 hardware_power = autotune_hardware_power (hashcat_ctx, device_param, device_param->kernel_threads);

  device_param->hardware_power = hardware_power;

  const u32 kernel_power = device_param->hardware_power * device_param->kernel_accel;

  device_param->kernel_power = kernel_power;

  //printf ("Final: %d %d %d %d %d\n", kernel_accel, kernel_loops, kernel_threads, hardware_power, kernel_power);

  return 0;
}

HC_THREAD_FUNC thread_autotune (void *p)
{
  thread_param_t *thread_param = (thread_param_t *) p;

  hashcat_ctx_t *hashcat_ctx = thread_param->hashcat_ctx;
  backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  if (backend_ctx->enabled == false) return 0;

  hc_device_param_t *device_param = backend_ctx->devices_param + thread_param->tid;

  if (device_param->skipped == true) return 0;
  if (device_param->skipped_warning == true) return 0;

  // init autotunes status and rc

  device_param->at_status = AT_STATUS_FAILED;
  device_param->at_rc = -1; // generic error

  // A bridge that replaced the loop kernel is what autotune times, and a bridge that keeps its state
  // per thread has to be set up on the thread that calls it. The self test and the cracking threads
  // do the same around their own work.

  bridge_ctx_t *bridge_ctx = hashcat_ctx->bridge_ctx;
  hashconfig_t *hashconfig = hashcat_ctx->hashconfig;
  hashes_t     *hashes     = hashcat_ctx->hashes;

  const bool bridge_thread = (bridge_ctx->enabled == true) && ((hashconfig->bridge_type & BRIDGE_TYPE_REPLACE_LOOP) != 0) && (bridge_ctx->thread_init != BRIDGE_DEFAULT);

  if (bridge_thread == true)
  {
    if (bridge_ctx->thread_init (hashcat_ctx, bridge_ctx->platform_context, device_param, hashconfig, hashes) == false)
    {
      bridges_failed (hashcat_ctx);

      device_param->skipped_warning = true;

      return 0;
    }
  }

  if (device_param->is_cuda == true)
  {
    if (hc_cuCtxPushCurrent (hashcat_ctx, device_param->cuda_context) == -1) return 0;
  }

  if (device_param->is_hip == true)
  {
    if (hc_hipSetDevice (hashcat_ctx, device_param->hip_device) == -1) return 0;
  }

  // check for autotune failure

  if (autotune (hashcat_ctx, device_param) == 0)
  {
    device_param->at_status = AT_STATUS_PASSED;
    device_param->at_rc = 0;

  }

  if (device_param->is_cuda == true)
  {
    CUcontext cuda_context_popped;

    if (hc_cuCtxPopCurrent (hashcat_ctx, &cuda_context_popped) == -1) return 0;
  }

  if (bridge_thread == true)
  {
    if (bridge_ctx->thread_term != BRIDGE_DEFAULT)
    {
      bridge_ctx->thread_term (hashcat_ctx, bridge_ctx->platform_context, device_param, hashconfig, hashes);
    }
  }

  return 0;
}

