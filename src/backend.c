/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#include "common.h"
#include "types.h"
#include "memory.h"
#include "locking.h"
#include "secp256k1_comb.h"
#include "thread.h"
#include "timer.h"
#include "tuningdb.h"
#include "rp.h"
#include "rp_cpu.h"
#include "mpsp.h"
#include "convert.h"
#include "debugfile.h"
#include "stdout.h"
#include "filehandling.h"
#include "wordlist.h"
#include "shared.h"
#include "hcwl_format.h"
#include "paw64.h"
#include "system.h"
#include "path.h"
#include "folder.h"
#include "hashes.h"
#include "interface.h"
#include "emu_inc_hash_md5.h"
#include "event.h"
#include "requirements.h"
#include "dynloader.h"
#include "feed_ctx.h"
#include "backend.h"
#include "bridges.h"
#include "terminal.h"
#include "recipe.h"
#include "hwmon.h"
#include "autotune.h"
#include "user_options.h"
#include "json.h"
#include "status_rc.h"

#if defined (__linux__)
#include <sys/ioctl.h>

static const char *const  dri_card0_path = "/dev/dri/card0";

static const char *const  drm_card0_vendor_path = "/sys/class/drm/card0/device/vendor";
static const char *const  drm_card0_driver_path = "/sys/class/drm/card0/device/driver";
#endif

static const u32 full01 = 0x01010101;
static const u32 full06 = 0x06060606;
static const u32 full80 = 0x80808080;

// Whether this run orders its candidates by length before the launch. The mode says whether the sort
// pays for itself and the user can turn it off, but -a 9 refuses it whatever either of them says: the
// kernel reads the account index off the work item id there, so a work item that changes places is a
// candidate tried against a different account.
//
// The straight kernel is the one that takes a whole candidate per work item, which is what makes the
// candidate's length the work item's cost. -a 4, -a 5 and -a 8 reach it too, because they run as
// ATTACK_MODE_GENERIC and a mode that hashes outside the kernel keeps its feed on the host. -a 3 and
// the combinator kernels have no host side index to permute, or rebuild the base word from the work
// item id, and outfile.c reads that id back unmapped.

static int run_hook23_host (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u32 salt_pos, const u64 pws_cnt);

static bool length_sort_possible (const hashcat_ctx_t *hashcat_ctx)
{
  const hashconfig_t         *hashconfig         = hashcat_ctx->hashconfig;
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  if (hashconfig->length_sort == false) return false;

  if (user_options_extra->attack_kern != ATTACK_KERN_STRAIGHT) return false;

  if (user_options->attack_mode == ATTACK_MODE_ASSOCIATION) return false;

  return true;
}

// The option is kept out of length_sort_possible () on purpose. The buffers are sized on that one and
// charged against accel_limit_host, so an option that also freed the memory would autotune to a
// different kernel_accel, and the one control anyone has for measuring what the sort is worth would
// be moving the launch geometry at the same time. The mode decides the footprint, the option decides
// only whether the sort runs.

static bool length_sort_enabled (const hashcat_ctx_t *hashcat_ctx)
{
  if (length_sort_possible (hashcat_ctx) == false) return false;

  if (hashcat_ctx->user_options->length_sort_disable == true) return false;

  return true;
}

// Candidate lengths are bounded by PW_MAX, so this is a counting sort rather than a comparison sort.
// That is not only cheaper, it is stable, which keeps crack positions ascending inside a length group,
// and it writes the permutation out while it places the entries, which is what the launch has to give
// back to every reader of gidvid that means a position in the feed.

static void sort_pws_idx_by_len (hc_device_param_t *device_param, const u64 pws_cnt)
{
  pw_idx_t *pws_idx      = device_param->pws_idx;
  pw_idx_t *pws_sort_idx = device_param->pws_sort_idx;
  u32      *pws_sort_map = device_param->pws_sort_map;

  if ((pws_idx == NULL) || (pws_sort_idx == NULL) || (pws_sort_map == NULL)) return;

  // one bucket per length, offset by one so the prefix sum below turns counts into start positions

  u64 bucket[PW_MAX + 2];

  memset (bucket, 0, sizeof (bucket));

  for (u64 i = 0; i < pws_cnt; i++)
  {
    const u32 len = pws_idx[i].len;

    // Every producer clamps to PW_MAX already. Nothing has been written yet at this point, so a feed
    // that does not leaves the launch unsorted instead of writing past the bucket array.

    if (len > PW_MAX) return;

    bucket[len + 1]++;
  }

  for (u32 len = 1; len <= PW_MAX + 1; len++) bucket[len] += bucket[len - 1];

  for (u64 i = 0; i < pws_cnt; i++)
  {
    const u64 dst = bucket[pws_idx[i].len]++;

    pws_sort_idx[dst] = pws_idx[i];
    pws_sort_map[dst] = (u32) i;

    // Where the two ends of the feed window went, which is the one thing a reader wants the map the
    // other way round for. See status_get_guess_candidates_dev ().

    if (i == 0)             device_param->pws_sort_head = dst;
    if (i == (pws_cnt - 1)) device_param->pws_sort_tail = dst;
  }

  // The entry at pws_cnt is the sentinel carrying the total word count, and the upload reads it right
  // after this returns, so it travels with the sorted copy. The launch then reads the sorted index and
  // the pipeline slot keeps the order the producer wrote, which is what stdout.c and the next batch's
  // bookkeeping still expect of it.

  pws_sort_idx[pws_cnt] = pws_idx[pws_cnt];

  device_param->pws_idx = pws_sort_idx;

  device_param->pws_sort_cnt = pws_cnt;
}

// Where the word behind a work item sat in the feed, which is what gidvid means everywhere outside the
// launch. Without a length sort the two are the same number.

u64 gidvid_to_feed_pos (const hc_device_param_t *device_param, const u64 gidvid)
{
  if (gidvid >= device_param->pws_sort_cnt) return gidvid;

  const u64 feed_pos = device_param->pws_sort_map[gidvid];

  return feed_pos;
}

// Where in the keyspace the word behind a work item came from. A batch counts on from
// words_off_launch until a run of its own begins, and from there the last run that begins at or
// before the word gives its position. See pw_run_t.
//
// A batch can hold a run after every reject, so the run is found by bisection rather than by a walk.
// The runs begin at ascending candidates, because pw_runs_from () moves a run that has none yet.

u128 gidvid_to_word_pos (const hc_device_param_t *device_param, const u64 gidvid)
{
  const u64 feed_pos = gidvid_to_feed_pos (device_param, gidvid);

  u32 lo = 0;
  u32 hi = device_param->runs_launch_cnt;

  while (lo < hi)
  {
    const u32 mid = lo + ((hi - lo) / 2);

    if (device_param->runs_launch_buf[mid].pws_idx > feed_pos)
    {
      hi = mid;
    }
    else
    {
      lo = mid + 1;
    }
  }

  // lo is the number of runs that begin at or before the word

  u64  run_idx = 0;
  u128 run_off = device_param->words_off_launch;

  if (lo > 0)
  {
    const pw_run_t *run = &device_param->runs_launch_buf[lo - 1];

    run_idx = run->pws_idx;
    run_off = run->words_off;
  }

  const u128 word_pos = run_off + (feed_pos - run_idx);

  return word_pos;
}

// How long one launch is allowed to take. It was a table of four, selected by -w, and a user who
// wanted speed had no reason to pick any of the lower three. The cost model does not produce the
// long launches the search based tuner did, so the responsiveness those profiles bought is no
// longer worth an option, and this is the value the old profile 3 used.

static const double TARGET_MSEC = 96;

HC_ALIGN(16)
static const u32 bzeros[4] = { 0, 0, 0, 0 };

// Two things about a device buffer are decided per slot and per backend rather than per call.
// OpenCL takes the access the kernels will make of it, and Metal takes the storage the buffer is
// given. CUDA and HIP take neither, so an allocation on those two reads no row from here.

static const cl_mem_flags opencl_mem_flags[HC_DEV_BUF_CNT] =
{
  [HC_DEV_BUF_PWS_BUF]        = CL_MEM_READ_WRITE,
  [HC_DEV_BUF_PWS_AMP_BUF]    = CL_MEM_READ_WRITE,
  [HC_DEV_BUF_PWS_COMP_BUF]   = CL_MEM_READ_ONLY,
  [HC_DEV_BUF_PWS_IDX]        = CL_MEM_READ_ONLY,
  [HC_DEV_BUF_RULES]          = CL_MEM_READ_ONLY,
  [HC_DEV_BUF_RULES_C]        = CL_MEM_READ_ONLY,
  [HC_DEV_BUF_COMBS]          = CL_MEM_READ_ONLY,
  [HC_DEV_BUF_COMBS_C]        = CL_MEM_READ_ONLY,
  [HC_DEV_BUF_BFS]            = CL_MEM_READ_ONLY,
  [HC_DEV_BUF_BFS_C]          = CL_MEM_READ_ONLY,
  [HC_DEV_BUF_TM_C]           = CL_MEM_READ_ONLY,
  [HC_DEV_BUF_BITMAP_S1_A]    = CL_MEM_READ_ONLY,
  [HC_DEV_BUF_BITMAP_S1_B]    = CL_MEM_READ_ONLY,
  [HC_DEV_BUF_BITMAP_S1_C]    = CL_MEM_READ_ONLY,
  [HC_DEV_BUF_BITMAP_S1_D]    = CL_MEM_READ_ONLY,
  [HC_DEV_BUF_BITMAP_S2_A]    = CL_MEM_READ_ONLY,
  [HC_DEV_BUF_BITMAP_S2_B]    = CL_MEM_READ_ONLY,
  [HC_DEV_BUF_BITMAP_S2_C]    = CL_MEM_READ_ONLY,
  [HC_DEV_BUF_BITMAP_S2_D]    = CL_MEM_READ_ONLY,
  [HC_DEV_BUF_PLAIN_BUFS]     = CL_MEM_READ_WRITE,
  [HC_DEV_BUF_DIGESTS_BUF]    = CL_MEM_READ_ONLY,
  [HC_DEV_BUF_DIGESTS_SHOWN]  = CL_MEM_READ_WRITE,
  [HC_DEV_BUF_SALT_BUFS]      = CL_MEM_READ_ONLY,
  [HC_DEV_BUF_ESALT_BUFS]     = CL_MEM_READ_ONLY,
  [HC_DEV_BUF_TMPS]           = CL_MEM_READ_WRITE,
  [HC_DEV_BUF_HOOKS]          = CL_MEM_READ_WRITE,
  [HC_DEV_BUF_RESULT]         = CL_MEM_READ_WRITE,
  [HC_DEV_BUF_EXTRA0_BUF]     = CL_MEM_READ_WRITE,
  [HC_DEV_BUF_EXTRA1_BUF]     = CL_MEM_READ_WRITE,
  [HC_DEV_BUF_EXTRA2_BUF]     = CL_MEM_READ_WRITE,
  [HC_DEV_BUF_EXTRA3_BUF]     = CL_MEM_READ_WRITE,
  [HC_DEV_BUF_ROOT_CSS_BUF]   = CL_MEM_READ_ONLY,
  [HC_DEV_BUF_MARKOV_CSS_BUF] = CL_MEM_READ_ONLY,
  [HC_DEV_BUF_ST_DIGESTS_BUF] = CL_MEM_READ_ONLY,
  [HC_DEV_BUF_ST_SALTS_BUF]   = CL_MEM_READ_ONLY,
  [HC_DEV_BUF_ST_ESALTS_BUF]  = CL_MEM_READ_ONLY,
  [HC_DEV_BUF_KERNEL_PARAM]   = CL_MEM_READ_ONLY,
  [HC_DEV_BUF_PCFG_CELLS]     = CL_MEM_READ_ONLY,
  [HC_DEV_BUF_PCFG_POOL]      = CL_MEM_READ_ONLY,
  [HC_DEV_BUF_PCFG_WMAP]      = CL_MEM_READ_ONLY,
  [HC_DEV_BUF_SWEEP_BUF]      = CL_MEM_READ_ONLY,
  [HC_DEV_BUF_GTABLE]         = CL_MEM_READ_ONLY,
};

#if defined (__APPLE__)
// Every buffer is Shared today. The table is here rather than a constant because the choice is a
// per buffer one, and a buffer that needs Private is a change to one row.

static const metalResourceStorageMode_t metal_storage_modes[HC_DEV_BUF_CNT] =
{
  [HC_DEV_BUF_PWS_BUF]        = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_PWS_AMP_BUF]    = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_PWS_COMP_BUF]   = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_PWS_IDX]        = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_RULES]          = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_RULES_C]        = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_COMBS]          = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_COMBS_C]        = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_BFS]            = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_BFS_C]          = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_TM_C]           = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_BITMAP_S1_A]    = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_BITMAP_S1_B]    = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_BITMAP_S1_C]    = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_BITMAP_S1_D]    = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_BITMAP_S2_A]    = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_BITMAP_S2_B]    = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_BITMAP_S2_C]    = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_BITMAP_S2_D]    = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_PLAIN_BUFS]     = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_DIGESTS_BUF]    = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_DIGESTS_SHOWN]  = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_SALT_BUFS]      = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_ESALT_BUFS]     = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_TMPS]           = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_HOOKS]          = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_RESULT]         = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_EXTRA0_BUF]     = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_EXTRA1_BUF]     = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_EXTRA2_BUF]     = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_EXTRA3_BUF]     = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_ROOT_CSS_BUF]   = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_MARKOV_CSS_BUF] = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_ST_DIGESTS_BUF] = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_ST_SALTS_BUF]   = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_ST_ESALTS_BUF]  = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_KERNEL_PARAM]   = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_PCFG_CELLS]     = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_PCFG_POOL]      = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_PCFG_WMAP]      = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_SWEEP_BUF]      = MTL_STORAGE_MODE_SHARED,
  [HC_DEV_BUF_GTABLE]         = MTL_STORAGE_MODE_SHARED,
};
#endif // __APPLE__

// Allocate one device buffer. The four runtimes take their arguments in four orders and answer with
// four different handle types, and that is the whole of the difference: a slot and a size mean the
// same thing on all of them.
//
// host_ptr is a buffer the device may be allowed to read in place rather than copy. CUDA and HIP
// have no such thing and ignore it. OpenCL and Metal may take it or may not, and a caller that hands
// one over reads back what happened rather than assuming.

static int hc_dev_mem_alloc (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, hc_dev_mem_t *mem, const hc_dev_buf_t slot, const u64 size, void *host_ptr)
{
  if (device_param->is_cuda == true)
  {
    if (hc_cuMemAlloc (hashcat_ctx, &mem->cuda, size) == -1) return -1;
  }

  if (device_param->is_hip == true)
  {
    if (hc_hipMemAlloc (hashcat_ctx, &mem->hip, size) == -1) return -1;
  }

  #if defined (__APPLE__)
  if (device_param->is_metal == true)
  {
    if (hc_mtlCreateBuffer (hashcat_ctx, device_param, device_param->metal_device, size, host_ptr, &mem->metal, metal_storage_modes[slot]) == -1) return -1;
  }
  #endif

  if (device_param->is_opencl == true)
  {
    if (hc_clCreateBuffer_ext (hashcat_ctx, device_param->opencl_context, opencl_mem_flags[slot], size, host_ptr, &mem->opencl) == -1) return -1;
  }

  return 0;
}

// One kernel argument, in the form the launch path expects to find it. CUDA, HIP and OpenCL are
// handed the address of the handle and read it when the kernel launches; Metal is handed the buffer
// itself. Every member of the union starts at the same address, so the first three are one
// expression and only Metal is its own.

void *hc_dev_kern_arg (hc_device_param_t *device_param, const hc_dev_buf_t slot)
{
  #if defined (__APPLE__)
  if (device_param->is_metal == true) return device_param->d_buf[slot].metal.buf_ptr;
  #endif

  return &device_param->d_buf[slot];
}

void *hc_dev_kern_arg_pool (hc_device_param_t *device_param, const u32 i)
{
  #if defined (__APPLE__)
  if (device_param->is_metal == true) return device_param->d_pcfg_pool[i].metal.buf_ptr;
  #endif

  return &device_param->d_pcfg_pool[i];
}

// The queue a launch is put on and the events that time it. Metal and OpenCL create neither: a
// Metal command queue comes with the device and an OpenCL event comes out of the enqueue call.
//
// Answers the name of the call that failed rather than a code, because that name is what the skip
// message shows the user.
//
// CUDA's context push is deliberately left standing. The rest of the setup for this device runs
// against it, and backend_session_destroy pushes its own.

static const char *hc_dev_queue_create (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param)
{
  if (device_param->is_cuda == true)
  {
    if (hc_cuCtxPushCurrent (hashcat_ctx, device_param->cuda_context) == -1) return "cuCtxPushCurrent() failed";

    if (hc_cuStreamCreate (hashcat_ctx, &device_param->cuda_stream, CU_STREAM_DEFAULT) == -1) return "cuStreamCreate() failed";

    if (hc_cuEventCreate (hashcat_ctx, &device_param->cuda_event1, CU_EVENT_BLOCKING_SYNC)  == -1) return "cuEventCreate() failed";
    if (hc_cuEventCreate (hashcat_ctx, &device_param->cuda_event2, CU_EVENT_BLOCKING_SYNC)  == -1) return "cuEventCreate() failed";
    if (hc_cuEventCreate (hashcat_ctx, &device_param->cuda_event3, CU_EVENT_DISABLE_TIMING) == -1) return "cuEventCreate() failed";

    if (hc_cuEventCreate (hashcat_ctx, &device_param->cuda_event_done, CU_EVENT_DISABLE_TIMING) == -1) return "cuEventCreate() failed";

    // Without pinned memory the launches take the synchronous path, so a failure here is not fatal.

    void *param  = NULL;
    void *result = NULL;

    if (hc_cuMemAllocHost (hashcat_ctx, &param,  sizeof (kernel_param_t)) == 0) device_param->launch_param_host  = param;
    if (hc_cuMemAllocHost (hashcat_ctx, &result, sizeof (u32))            == 0) device_param->launch_result_host = (u32 *) result;
  }

  if (device_param->is_hip == true)
  {
    if (hc_hipSetDevice (hashcat_ctx, device_param->hip_device) == -1) return "hipSetDevice() failed";

    if (hc_hipStreamCreateWithFlags (hashcat_ctx, &device_param->hip_stream, hipStreamDefault) == -1) return "hipStreamCreateWithFlags() failed";

    if (hc_hipEventCreateWithFlags (hashcat_ctx, &device_param->hip_event1, hipEventBlockingSync)  == -1) return "hipEventCreateWithFlags() failed";
    if (hc_hipEventCreateWithFlags (hashcat_ctx, &device_param->hip_event2, hipEventBlockingSync)  == -1) return "hipEventCreateWithFlags() failed";
    if (hc_hipEventCreateWithFlags (hashcat_ctx, &device_param->hip_event3, hipEventDisableTiming) == -1) return "hipEventCreateWithFlags() failed";

    if (hc_hipEventCreateWithFlags (hashcat_ctx, &device_param->hip_event_done, hipEventDisableTiming) == -1) return "hipEventCreateWithFlags() failed";

    void *param  = NULL;
    void *result = NULL;

    if (hc_hipHostMalloc (hashcat_ctx, &param,  sizeof (kernel_param_t)) == 0) device_param->launch_param_host  = param;
    if (hc_hipHostMalloc (hashcat_ctx, &result, sizeof (u32))            == 0) device_param->launch_result_host = (u32 *) result;
  }

  // OpenCL has no call for pinned memory, but a buffer the runtime places in host memory and that
  // stays mapped serves as such. Copies into ordinary memory went through a staging step that let the
  // read finish as late as the blocking one had. The count sits at the start, the parameters at an
  // aligned offset behind it.
  //
  // Intel devices keep the blocking readback. On an Arc A770, a hashcat killed in the middle of a
  // launch by a pipe closing on it made the xe driver report "Engine memory CAT error" while an
  // asynchronous copy still targeted this buffer, and the next process could hang.

  const bool intel = (device_param->opencl_device_vendor_id == VENDOR_ID_INTEL_SDK) || (device_param->opencl_device_vendor_id == VENDOR_ID_INTEL_BEIGNET);

  if ((device_param->is_opencl == true) && ((device_param->opencl_device_type & CL_DEVICE_TYPE_CPU) == 0) && (intel == false))
  {
    const size_t size = 64 + sizeof (kernel_param_t);

    cl_mem buf = NULL;

    if (hc_clCreateBuffer (hashcat_ctx, device_param->opencl_context, CL_MEM_READ_WRITE | CL_MEM_ALLOC_HOST_PTR, size, NULL, &buf) == 0)
    {
      void *ptr = NULL;

      if (hc_clEnqueueMapBuffer (hashcat_ctx, device_param->opencl_command_queue, buf, CL_TRUE, CL_MAP_READ | CL_MAP_WRITE, 0, size, 0, NULL, NULL, &ptr) == 0)
      {
        device_param->opencl_launch_buf  = buf;
        device_param->launch_result_host = (u32 *) ptr;
        device_param->launch_param_host  = (u8 *) ptr + 64;
      }
      else
      {
        hc_clReleaseMemObject (hashcat_ctx, buf);
      }
    }
  }

  return NULL;
}

// Make this device the one the runtime's next call acts on. CUDA keeps a context stack per thread
// and HIP a current device; Metal and OpenCL name the device in every call and need neither.
//
// CUDA's is a push, so every bind has to be paired with an unbind on every path out, including the
// error ones. That is what the single-exit shape of the callers below is for.

int hc_dev_bind (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param)
{
  if (device_param->is_cuda == true)
  {
    if (hc_cuCtxPushCurrent (hashcat_ctx, device_param->cuda_context) == -1) return -1;
  }

  if (device_param->is_hip == true)
  {
    if (hc_hipSetDevice (hashcat_ctx, device_param->hip_device) == -1) return -1;
  }

  return 0;
}

int hc_dev_unbind (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param)
{
  if (device_param->is_cuda == true)
  {
    // The pop goes into a local. device_param->cuda_context is written by thread_calc () from its own
    // thread, so a second writer here would be two threads racing on hashcat's own handle.

    CUcontext cuda_context_unused;

    if (hc_cuCtxPopCurrent (hashcat_ctx, &cuda_context_unused) == -1) return -1;
  }

  return 0;
}

// Wait for everything this device has been given. Metal and OpenCL copies made through the primitives
// above are already blocking by the time they return, so only the two stream backends have anything
// left to wait for.

int hc_dev_synchronize (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param)
{
  if (device_param->is_cuda == true)
  {
    if (hc_cuStreamSynchronize (hashcat_ctx, device_param->cuda_stream) == -1) return -1;
  }

  if (device_param->is_hip == true)
  {
    if (hc_hipStreamSynchronize (hashcat_ctx, device_param->hip_stream) == -1) return -1;
  }

  return 0;
}

// Point a slot at a symbol the built program already holds, rather than at an allocation of ours.
// CUDA and HIP put the rule and mask tables in constant memory that way, which is faster to read than
// a buffer and is released when the module unloads. Metal and OpenCL have no equivalent and allocate
// instead, so this answers false there and the caller allocates.
//
// A slot filled this way is marked borrowed, and backend_session_destroy skips it: freeing a pointer
// into a loaded module is not ours to do.

static int hc_dev_mem_const_symbol (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const hc_dev_buf_t slot, const char *symbol_name, bool *taken)
{
  *taken = false;

  size_t symbol_size = 0;

  if (device_param->is_cuda == true)
  {
    if (hc_cuModuleGetGlobal (hashcat_ctx, &device_param->d_buf[slot].cuda, &symbol_size, device_param->cuda_module[HC_DEV_PROGRAM_MAIN], symbol_name) == -1) return -1;

    *taken = true;
  }

  if (device_param->is_hip == true)
  {
    if (hc_hipModuleGetGlobal (hashcat_ctx, &device_param->d_buf[slot].hip, &symbol_size, device_param->hip_module[HC_DEV_PROGRAM_MAIN], symbol_name) == -1) return -1;

    *taken = true;
  }

  device_param->d_buf_borrowed[slot] = *taken;

  return 0;
}

// Start whatever has been queued. Only OpenCL queues: the other three have already done the work by
// the time their call returns.

int hc_dev_queue_flush (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param)
{
  if (device_param->is_opencl == true)
  {
    if (hc_clFlush (hashcat_ctx, device_param->opencl_command_queue) == -1) return -1;
  }

  return 0;
}

// Release one device buffer and forget it. Every one of these is safe on a buffer that was never
// allocated, which is what lets the teardown walk the whole list rather than repeat the conditions
// the setup allocated under.

static void hc_dev_mem_free (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, hc_dev_mem_t *mem)
{
  if (device_param->is_cuda == true)
  {
    hc_cuMemFreePtr (hashcat_ctx, &mem->cuda);
  }

  if (device_param->is_hip == true)
  {
    hc_hipMemFreePtr (hashcat_ctx, &mem->hip);
  }

  #if defined (__APPLE__)
  if (device_param->is_metal == true)
  {
    hc_mtlReleaseMemObject (hashcat_ctx, device_param, &mem->metal);
  }
  #endif

  if (device_param->is_opencl == true)
  {
    hc_clReleaseMemObjectPtr (hashcat_ctx, &mem->opencl);
  }
}

// Host to device. OpenCL and Metal can start the copy at an offset into the buffer; CUDA and HIP
// cannot, so an offset there is folded into the address.

int hc_dev_memcpy_h2d (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, hc_dev_mem_t mem, const u64 offset, const void *src, const u64 size)
{
  // Nothing to copy. CUDA and HIP accept a zero length transfer as a no-op, while Metal, AMD's
  // OpenCL and PoCL all refuse one. Metal reports an invalid buffer size and the two OpenCL
  // runtimes return CL_INVALID_VALUE.
  //
  // Several of the sizes handed to this function are counts the host worked out and can legitimately
  // come out zero: a mask of markers only has no character positions, and an amplifier chunk whose
  // every word was rejected holds no items. Returning early on those keeps a run from ending on one
  // backend where another completes it.

  if (size == 0) return 0;

  if (device_param->is_cuda == true)
  {
    if (hc_cuMemcpyHtoD (hashcat_ctx, mem.cuda + offset, src, size) == -1) return -1;
  }

  if (device_param->is_hip == true)
  {
    if (hc_hipMemcpyHtoD (hashcat_ctx, (char *) mem.hip + offset, src, size) == -1) return -1;
  }

  #if defined (__APPLE__)
  if (device_param->is_metal == true)
  {
    if (hc_mtlMemcpyHtoD (hashcat_ctx, device_param, device_param->metal_device, device_param->metal_command_queue, mem.metal, offset, src, size) == -1) return -1;
  }
  #endif

  if (device_param->is_opencl == true)
  {
    if (hc_clEnqueueWriteBuffer (hashcat_ctx, device_param->opencl_command_queue, mem.opencl, CL_TRUE, offset, size, src, 0, NULL, NULL) == -1) return -1;
  }

  return 0;
}

// Device to host, the same story the other way round.

int hc_dev_memcpy_d2h (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, void *dst, hc_dev_mem_t mem, const u64 offset, const u64 size)
{
  if (size == 0) return 0;

  if (device_param->is_cuda == true)
  {
    if (hc_cuMemcpyDtoH (hashcat_ctx, dst, mem.cuda + offset, size) == -1) return -1;
  }

  if (device_param->is_hip == true)
  {
    if (hc_hipMemcpyDtoH (hashcat_ctx, dst, (char *) mem.hip + offset, size) == -1) return -1;
  }

  #if defined (__APPLE__)
  if (device_param->is_metal == true)
  {
    if (hc_mtlMemcpyDtoH (hashcat_ctx, device_param, device_param->metal_device, device_param->metal_command_queue, dst, mem.metal, offset, size) == -1) return -1;
  }
  #endif

  if (device_param->is_opencl == true)
  {
    if (hc_clEnqueueReadBuffer (hashcat_ctx, device_param->opencl_command_queue, mem.opencl, CL_TRUE, offset, size, dst, 0, NULL, NULL) == -1) return -1;
  }

  return 0;
}

// Device to device, within one device.

int hc_dev_memcpy_d2d (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, hc_dev_mem_t dst, const u64 dst_offset, hc_dev_mem_t src, const u64 src_offset, const u64 size)
{
  if (size == 0) return 0;

  if (device_param->is_cuda == true)
  {
    if (hc_cuMemcpyDtoD (hashcat_ctx, dst.cuda + dst_offset, src.cuda + src_offset, size) == -1) return -1;
  }

  if (device_param->is_hip == true)
  {
    if (hc_hipMemcpyDtoD (hashcat_ctx, (char *) dst.hip + dst_offset, (char *) src.hip + src_offset, size) == -1) return -1;
  }

  #if defined (__APPLE__)
  if (device_param->is_metal == true)
  {
    if (hc_mtlMemcpyDtoD (hashcat_ctx, device_param, device_param->metal_command_queue, dst.metal, dst_offset, src.metal, src_offset, size) == -1) return -1;
  }
  #endif

  if (device_param->is_opencl == true)
  {
    if (hc_clEnqueueCopyBuffer (hashcat_ctx, device_param->opencl_command_queue, src.opencl, dst.opencl, src_offset, dst_offset, size, 0, NULL, NULL) == -1) return -1;
  }

  return 0;
}

/* forward declarations */
static void rebuild_pws_compressed_append (hc_device_param_t *device_param, const u64 pws_cnt, const u8 chr);
//
static bool is_same_device (const hc_device_param_t *src, const hc_device_param_t *dst)
{
  // First check by PCI address

  if (src->pcie_domain   != dst->pcie_domain)   return false; // PCI domain not available on OpenCL
  if (src->pcie_bus      != dst->pcie_bus)      return false;
  if (src->pcie_device   != dst->pcie_device)   return false;
  if (src->pcie_function != dst->pcie_function) return false;

  // macOS still can't distinguish the devices by PCIe bus:

  if (src->device_processors != dst->device_processors) return false;

  // CUDA can't have aliases

  if ((src->is_cuda == true) && (dst->is_cuda == true)) return false;

  // HIP can't have aliases

  if ((src->is_hip == true) && (dst->is_hip == true)) return false;

  #if defined (__APPLE__)
  // Metal can't have aliases

  if ((src->is_metal == true) && (dst->is_metal == true)) return false;

  // But Metal and OpenCL can have aliases

  if ((src->is_metal == true) && (dst->is_opencl == true))
  {
    // Prevents hashcat, when started with x86_64 emulation on Apple Silicon, from showing the Apple M1 OpenCL CPU as an alias for the Apple M1 Metal GPU

    if (src->opencl_device_type != dst->opencl_device_type) return false;
  }
  #endif

  // But OpenCL can have aliases

  if ((src->is_opencl == true) && (dst->is_opencl == true))
  {
    // Intel CPU and embedded GPU would survive up to here!

    if (src->opencl_device_type != dst->opencl_device_type) return false;

    // There should be no aliases on the same opencl platform

    if (src->opencl_platform_id == dst->opencl_platform_id) return false;
  }

  return true;
}

// The kernels a run walks, in launch order. It is every slot the cracking loop can name with
// KERN_RUN_*, which is a subset of the slots a device holds: the amplifier, the mask processor and
// the utility kernels are launched from their own paths and never come through here.

static const hc_dev_kern_t kern_run_all[] =
{
  HC_DEV_KERN_1,
  HC_DEV_KERN_12,
  HC_DEV_KERN_2P,
  HC_DEV_KERN_2,
  HC_DEV_KERN_2E,
  HC_DEV_KERN_23,
  HC_DEV_KERN_3,
  HC_DEV_KERN_4,
  HC_DEV_KERN_INIT2,
  HC_DEV_KERN_LOOP2P,
  HC_DEV_KERN_LOOP2,
  HC_DEV_KERN_INIT3,
  HC_DEV_KERN_LOOP3P,
  HC_DEV_KERN_LOOP3,
  HC_DEV_KERN_AUX1,
  HC_DEV_KERN_AUX2,
  HC_DEV_KERN_AUX3,
  HC_DEV_KERN_AUX4,
  HC_DEV_KERN_AUX5,
  HC_DEV_KERN_AUX6,
  HC_DEV_KERN_AUX7,
  HC_DEV_KERN_1R,
  HC_DEV_KERN_2R,
  HC_DEV_KERN_3R,
};

static const int kern_run_cnt = sizeof (kern_run_all) / sizeof (kern_run_all[0]);

// KERN_RUN_* is what a module and the cracking loop speak and its values are part of what a plugin
// is compiled against, so they stay where they are. This is the one place they become the index the
// handle and measurement arrays are read with.

static hc_dev_kern_t kern_run_to_slot (const int kern_run)
{
  switch (kern_run)
  {
    case KERN_RUN_1:      return HC_DEV_KERN_1;
    case KERN_RUN_12:     return HC_DEV_KERN_12;
    case KERN_RUN_2P:     return HC_DEV_KERN_2P;
    case KERN_RUN_2:      return HC_DEV_KERN_2;
    case KERN_RUN_2E:     return HC_DEV_KERN_2E;
    case KERN_RUN_23:     return HC_DEV_KERN_23;
    case KERN_RUN_3:      return HC_DEV_KERN_3;
    case KERN_RUN_4:      return HC_DEV_KERN_4;
    case KERN_RUN_INIT2:  return HC_DEV_KERN_INIT2;
    case KERN_RUN_LOOP2P: return HC_DEV_KERN_LOOP2P;
    case KERN_RUN_LOOP2:  return HC_DEV_KERN_LOOP2;
    case KERN_RUN_INIT3:  return HC_DEV_KERN_INIT3;
    case KERN_RUN_LOOP3P: return HC_DEV_KERN_LOOP3P;
    case KERN_RUN_LOOP3:  return HC_DEV_KERN_LOOP3;
    case KERN_RUN_AUX1:   return HC_DEV_KERN_AUX1;
    case KERN_RUN_AUX2:   return HC_DEV_KERN_AUX2;
    case KERN_RUN_AUX3:   return HC_DEV_KERN_AUX3;
    case KERN_RUN_AUX4:   return HC_DEV_KERN_AUX4;
    case KERN_RUN_AUX5:   return HC_DEV_KERN_AUX5;
    case KERN_RUN_AUX6:   return HC_DEV_KERN_AUX6;
    case KERN_RUN_AUX7:   return HC_DEV_KERN_AUX7;
  }

  return HC_DEV_KERN_CNT;
}

// The auxiliary kernels in slot order, so the kernel setup and the association run walk them rather
// than repeat a block per slot. Adding a slot is eight lines: one entry here, one in the switch
// above, one in kern_run_all above that, one in aux_kern_run_selftest in selftest.c, and in types.h
// one each in kern_run_t, hc_dev_kern_t, the KERN_BIT_ defines and AUX_KERNEL_CNT.
//
// Only the four in types.h are checked for you. Raising AUX_KERNEL_CNT without extending both
// aux_kern_run tables compiles without a diagnostic and leaves the new slot reading kern_run 0. A
// slot missing from kern_run_all compiles too, and its private memory is left out of the device
// memory estimate.

static const int aux_kern_run[AUX_KERNEL_CNT] =
{
  KERN_RUN_AUX1,
  KERN_RUN_AUX2,
  KERN_RUN_AUX3,
  KERN_RUN_AUX4,
  KERN_RUN_AUX5,
  KERN_RUN_AUX6,
  KERN_RUN_AUX7,
};

static void **kernel_params_mp_with_id (hc_device_param_t *device_param, const int kern_run)
{
  switch (kern_run)
  {
    case KERN_RUN_MP:   return device_param->kernel_params_mp;
    case KERN_RUN_MP_L: return device_param->kernel_params_mp_l;
    case KERN_RUN_MP_R: return device_param->kernel_params_mp_r;
  }

  return NULL;
}

static hc_dev_kern_t kern_run_mp_to_slot (const int kern_run)
{
  switch (kern_run)
  {
    case KERN_RUN_MP:   return HC_DEV_KERN_MP;
    case KERN_RUN_MP_L: return HC_DEV_KERN_MP_L;
    case KERN_RUN_MP_R: return HC_DEV_KERN_MP_R;
  }

  return HC_DEV_KERN_CNT;
}

#if defined (__APPLE__)
// Every other backend answers this with the private memory a single work item holds:
// CU_FUNC_ATTRIBUTE_LOCAL_SIZE_BYTES on CUDA, HIP_FUNC_ATTRIBUTE_LOCAL_SIZE_BYTES on HIP,
// CL_KERNEL_PRIVATE_MEM_SIZE on OpenCL. Metal has no equivalent. It offers
// staticThreadgroupMemoryLength, which is the memory shared by a whole threadgroup - a different
// quantity, and one that callers here multiply by a per-work-item count.
//
// Reporting it anyway made a kernel with 8 KiB of ordinary threadgroup memory look like a kernel
// spilling 8 KiB per work item. Answer 0, which every caller already treats as "not known", rather
// than a number that happens to have the same units.

int metal_query_max_local_size_bytes (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED hc_device_param_t *device_param)
{
  return 0;
}
#endif

int opencl_query_threads_per_block (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, cl_kernel kernel)
{
  size_t threads_per_block = 0;

  if (hc_clGetKernelWorkGroupInfo (hashcat_ctx, kernel, device_param->opencl_device, CL_KERNEL_WORK_GROUP_SIZE, sizeof (threads_per_block), &threads_per_block, NULL) == -1) return -1;

  return threads_per_block;
}

int opencl_query_max_local_size_bytes (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param)
{
  size_t max_local_size_bytes = 0;

  for (int kern_run_idx = 0; kern_run_idx < kern_run_cnt; kern_run_idx++)
  {
    cl_kernel kernel = device_param->opencl_kernel[kern_run_all[kern_run_idx]];

    if (kernel == NULL) continue;

    size_t local_size_bytes = 0;

    if (hc_clGetKernelWorkGroupInfo (hashcat_ctx, kernel, device_param->opencl_device, CL_KERNEL_PRIVATE_MEM_SIZE, sizeof (local_size_bytes), &local_size_bytes, NULL) == -1) return -1;

    if (local_size_bytes == 0) continue;

    max_local_size_bytes = MAX (max_local_size_bytes, local_size_bytes);
  }

  return (int) max_local_size_bytes;
}

int hip_query_num_regs (hashcat_ctx_t *hashcat_ctx, hipFunction_t hip_function)
{
  int num_regs = 0;

  if (hc_hipFuncGetAttribute (hashcat_ctx, &num_regs, HIP_FUNC_ATTRIBUTE_NUM_REGS, hip_function) == -1) return -1;

  return num_regs;
}

int hip_query_threads_per_block (hashcat_ctx_t *hashcat_ctx, hipFunction_t hip_function)
{
  int threads_per_block = 0;

  if (hc_hipFuncGetAttribute (hashcat_ctx, &threads_per_block, HIP_FUNC_ATTRIBUTE_MAX_THREADS_PER_BLOCK, hip_function) == -1) return -1;

  return threads_per_block;
}

int hip_query_max_local_size_bytes (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param)
{
  int max_local_size_bytes = 0;

  for (int kern_run_idx = 0; kern_run_idx < kern_run_cnt; kern_run_idx++)
  {
    hipFunction_t hip_function = device_param->hip_function[kern_run_all[kern_run_idx]];

    if (hip_function == NULL) continue;

    int local_size_bytes = 0;

    if (hc_hipFuncGetAttribute (hashcat_ctx, &local_size_bytes, HIP_FUNC_ATTRIBUTE_LOCAL_SIZE_BYTES, hip_function) == -1) return -1;

    if (local_size_bytes == 0) continue;

    max_local_size_bytes = MAX (max_local_size_bytes, local_size_bytes);
  }

  return max_local_size_bytes;
}

int cuda_query_num_regs (hashcat_ctx_t *hashcat_ctx, CUfunction cuda_function)
{
  int num_regs = 0;

  if (hc_cuFuncGetAttribute (hashcat_ctx, &num_regs, CU_FUNC_ATTRIBUTE_NUM_REGS, cuda_function) == -1) return -1;

  return num_regs;
}

int cuda_query_threads_per_block (hashcat_ctx_t *hashcat_ctx, CUfunction cuda_function)
{
  int threads_per_block = 0;

  if (hc_cuFuncGetAttribute (hashcat_ctx, &threads_per_block, CU_FUNC_ATTRIBUTE_MAX_THREADS_PER_BLOCK, cuda_function) == -1) return -1;

  return threads_per_block;
}

int cuda_query_max_local_size_bytes (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param)
{
  int max_local_size_bytes = 0;

  for (int kern_run_idx = 0; kern_run_idx < kern_run_cnt; kern_run_idx++)
  {
    CUfunction cuda_function = device_param->cuda_function[kern_run_all[kern_run_idx]];

    if (cuda_function == NULL) continue;

    int local_size_bytes = 0;

    if (hc_cuFuncGetAttribute (hashcat_ctx, &local_size_bytes, CU_FUNC_ATTRIBUTE_LOCAL_SIZE_BYTES, cuda_function) == -1) return -1;

    if (local_size_bytes == 0) continue;

    max_local_size_bytes = MAX (max_local_size_bytes, local_size_bytes);
  }

  return max_local_size_bytes;
}

static int backend_ctx_find_alias_devices (hashcat_ctx_t *hashcat_ctx)
{
  backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;
  user_options_t *user_options = hashcat_ctx->user_options;

  // first identify all aliases

  for (int backend_devices_cnt_src = 0; backend_devices_cnt_src < backend_ctx->backend_devices_cnt; backend_devices_cnt_src++)
  {
    hc_device_param_t *device_param_src = &backend_ctx->devices_param[backend_devices_cnt_src];

    for (int backend_devices_cnt_dst = backend_devices_cnt_src + 1; backend_devices_cnt_dst < backend_ctx->backend_devices_cnt; backend_devices_cnt_dst++)
    {
      hc_device_param_t *device_param_dst = &backend_ctx->devices_param[backend_devices_cnt_dst];

      if (is_same_device (device_param_src, device_param_dst) == false) continue;

      device_param_src->device_id_alias_buf[device_param_src->device_id_alias_cnt] = device_param_dst->device_id;
      device_param_src->device_id_alias_cnt++;

      device_param_dst->device_id_alias_buf[device_param_dst->device_id_alias_cnt] = device_param_src->device_id;
      device_param_dst->device_id_alias_cnt++;
    }
  }

  // find the alias to skip

  for (int backend_devices_pos = 0; backend_devices_pos < backend_ctx->backend_devices_cnt; backend_devices_pos++)
  {
    hc_device_param_t *backend_device = &backend_ctx->devices_param[backend_devices_pos];

    if (backend_device->skipped == true) continue;
    if (backend_device->skipped_warning == true) continue;

    for (int device_id_alias_pos = 0; device_id_alias_pos < backend_device->device_id_alias_cnt; device_id_alias_pos++)
    {
      const int alias_pos = backend_device->device_id_alias_buf[device_id_alias_pos];

      hc_device_param_t *alias_device = &backend_ctx->devices_param[alias_pos];

      if (alias_device->skipped == true) continue;
      if (alias_device->skipped_warning == true) continue;

      // this lets CUDA devices survive over OpenCL

      if (alias_device->is_cuda == true) continue;

      // this lets HIP devices survive over OpenCL

      if (alias_device->is_hip == true) continue;

      #if defined (__APPLE__)
      // this lets Metal devices survive over OpenCL

      if (alias_device->is_metal == true) continue;
      #endif

      // this lets native OpenCL runtime survive over generic OpenCL runtime

      if (alias_device->opencl_device_type & CL_DEVICE_TYPE_CPU)
      {
        if (alias_device->opencl_platform_vendor_id == alias_device->opencl_device_vendor_id) continue;
      }

      alias_device->skipped = true;

      backend_ctx->opencl_devices_active--;
      backend_ctx->backend_devices_active--;

      // show a warning for specifically listed devices if they are an alias

      if (backend_ctx->backend_devices_filter[alias_device->device_id] == 1 && user_options->quiet == false)
      {
        event_log_warning (hashcat_ctx, "The device #%d specifically listed was skipped because it is an alias of device #%d", alias_device->device_id + 1, backend_device->device_id + 1);
        event_log_warning (hashcat_ctx, NULL);
      }
    }
  }

  return -1;
}

// Set HASHCAT_NO_AMD_FREE_MEM to ignore CL_DEVICE_GLOBAL_FREE_MEMORY_AMD and fall back to the older
// estimate. Exists to A/B the query against what the OpenCL path used to assume, which was the whole
// card, and as an escape hatch if a driver is ever found that answers it wrongly.

static bool amd_free_mem_disabled (void)
{
  static int cache = -1;

  return hc_env_flag ("HASHCAT_NO_AMD_FREE_MEM", &cache);
}

#if defined (__linux__)

// DRM_XE_DEVICE_QUERY_MEM_REGIONS reports the size of each memory region of an xe card and the
// bytes every process together holds there. The layouts are those of the kernel's drm/xe_drm.h,
// which older distributions do not ship.

typedef struct xe_device_query
{
  u64 extensions;
  u32 query;
  u32 size;
  u64 data;
  u64 reserved[2];

} xe_device_query_t;

typedef struct xe_mem_region
{
  u16 mem_class;
  u16 instance;
  u32 min_page_size;
  u64 total_size;
  u64 used;
  u64 cpu_visible_size;
  u64 cpu_visible_used;
  u64 reserved[6];

} xe_mem_region_t;

typedef struct xe_query_mem_regions
{
  u32 num_mem_regions;
  u32 pad;

  xe_mem_region_t mem_regions[];

} xe_query_mem_regions_t;

#define XE_IOCTL_DEVICE_QUERY       _IOWR ('d', 0x40 + 0x00, xe_device_query_t)
#define XE_DEVICE_QUERY_MEM_REGIONS 1
#define XE_MEM_REGION_CLASS_VRAM    1

// Returns false when the driver gives no figure. Linux 6.18, 6.17.4 and 6.12.54 report the used
// figure to every process. Earlier kernels report it only to a process with CAP_PERFMON or
// CAP_SYS_ADMIN, and 0 to everyone else. A real reading is never 0, because the driver keeps some
// VRAM for itself. A full card is an answer, 0 bytes free, and not a missing one.

static bool xe_vram_free_fd (const int fd, u64 *vram_free)
{
  xe_device_query_t query;

  memset (&query, 0, sizeof (query));

  query.query = XE_DEVICE_QUERY_MEM_REGIONS;

  if (ioctl (fd, XE_IOCTL_DEVICE_QUERY, &query) == -1) return false;

  if (query.size < sizeof (xe_query_mem_regions_t)) return false;

  xe_query_mem_regions_t *regions = (xe_query_mem_regions_t *) hccalloc (1, query.size);

  if (regions == NULL) return false;

  query.data = (u64) (uintptr_t) regions;

  u64 total = 0;
  u64 used  = 0;

  if (ioctl (fd, XE_IOCTL_DEVICE_QUERY, &query) == 0)
  {
    const u32 regions_max = (query.size - sizeof (xe_query_mem_regions_t)) / sizeof (xe_mem_region_t);

    const u32 regions_cnt = MIN (regions->num_mem_regions, regions_max);

    for (u32 i = 0; i < regions_cnt; i++)
    {
      const xe_mem_region_t *region = &regions->mem_regions[i];

      if (region->mem_class != XE_MEM_REGION_CLASS_VRAM) continue;

      total += region->total_size;
      used  += region->used;
    }
  }

  hcfree (regions);

  if (used == 0) return false;

  *vram_free = (used >= total) ? 0 : total - used;

  return true;
}

// The OpenCL device is found by its PCI address. It counts only if the driver bound to it is xe,
// and its render node is the one listed in the device's drm folder in sysfs.

static bool xe_vram_free (const hc_device_param_t *device_param, u64 *vram_free)
{
  char syspath[64];

  snprintf (syspath, sizeof (syspath), "/sys/bus/pci/devices/%04x:%02x:%02x.%x", device_param->pcie_domain, device_param->pcie_bus, device_param->pcie_device, device_param->pcie_function);

  char link_path[HCBUFSIZ_TINY];

  snprintf (link_path, sizeof (link_path), "%s/driver", syspath);

  char driver[HCBUFSIZ_TINY];

  const ssize_t driver_len = readlink (link_path, driver, sizeof (driver) - 1);

  if (driver_len == -1) return false;

  driver[driver_len] = 0;

  const char *driver_name = strrchr (driver, '/');

  if (driver_name == NULL) return false;

  if (strcmp (driver_name, "/xe") != 0) return false;

  char drm_path[HCBUFSIZ_TINY];

  snprintf (drm_path, sizeof (drm_path), "%s/drm", syspath);

  DIR *dir = opendir (drm_path);

  if (dir == NULL) return false;

  char node_path[HCBUFSIZ_TINY];

  node_path[0] = 0;

  struct dirent *entry = NULL;

  while ((entry = readdir (dir)) != NULL)
  {
    if (strncmp (entry->d_name, "renderD", 7) != 0) continue;

    snprintf (node_path, sizeof (node_path), "/dev/dri/%s", entry->d_name);

    break;
  }

  closedir (dir);

  if (node_path[0] == 0) return false;

  const int fd = open (node_path, O_RDWR | O_CLOEXEC);

  if (fd == -1) return false;

  const bool answered = xe_vram_free_fd (fd, vram_free);

  close (fd);

  return answered;
}

#endif

// Drop a device, and say what for.
//
// A device the user excluded is not a loss, so those pass NULL and leave the reason empty. Everything
// else here is a device hashcat wanted and could not have: a runtime call that failed, or a device
// that cannot run the kernels. Enumeration prints the runtime's own error as it happens, but that
// line does not say which device it belonged to and scrolls past on a rig with a dozen of them, so
// the reason is kept on the device and summarised once at the end.

static void device_skip (hc_device_param_t *device_param, const char *reason)
{
  device_param->skipped = true;

  if (reason == NULL) return;

  snprintf (device_param->skipped_reason, sizeof (device_param->skipped_reason), "%s", reason);
}

// --stdout is one stream, so it is produced by one device.
//
// No hashing happens under --stdout. generic.c clears dev_enable for it, so every candidate is built on
// the host and a backend device is only a thread that fills a buffer and prints it. Several of them
// divide the keyspace between them and print their own slice, and the slices reach stdout in whatever
// order the threads reach process_stdout (). Each slice is internally correct, so the output holds every
// candidate exactly once, in blocks that are individually in order and collectively are not.
//
// That is invisible for -a 0 and -a 3, whose host side producers are slow enough that the first device
// is always still ahead, and plain for -a 4, where a grammar hands out base words fast enough for the
// second device to finish a slice first. It shows on a machine with two GPUs and hides on one where
// --stdout picked a single CPU device, which is why it reads as a platform difference and is not one.
//
// A candidate order is what a PCFG attack is for, and a ruleset can only be compared against another if
// the two produce candidates in the same order, so the ordering is worth more here than the throughput.
// Two devices print 40 million candidates in 0.58 seconds against 0.75 for one, because the writes are
// serialised on mux_outfile either way and only the fill runs in parallel.

static void backend_ctx_devices_stdout_single (hashcat_ctx_t *hashcat_ctx)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->stdout_flag == false) return;

  backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  bool kept = false;

  for (int backend_devices_pos = 0; backend_devices_pos < backend_ctx->backend_devices_cnt; backend_devices_pos++)
  {
    hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_pos];

    if (device_param->skipped         == true) continue;
    if (device_param->skipped_warning == true) continue;

    if (kept == false)
    {
      kept = true;

      continue;
    }

    device_skip (device_param, NULL);

    if      (device_param->is_cuda   == true) backend_ctx->cuda_devices_active--;
    else if (device_param->is_hip    == true) backend_ctx->hip_devices_active--;
    #if defined (__APPLE__)
    else if (device_param->is_metal  == true) backend_ctx->metal_devices_active--;
    #endif
    else if (device_param->is_opencl == true) backend_ctx->opencl_devices_active--;

    backend_ctx->backend_devices_active--;
  }
}

static bool is_gpu_device (const hc_device_param_t *device_param)
{
  if (device_param->is_cuda   == true) return true;
  if (device_param->is_hip    == true) return true;

  #if defined (__APPLE__)
  if (device_param->is_metal  == true) return true;
  #endif

  if (device_param->is_opencl == true)
  {
    return (device_param->opencl_device_type & CL_DEVICE_TYPE_GPU) != 0;
  }

  return false;
}

// An integrated GPU sits on the CPU package and shares the memory controller with the host. Next to
// a discrete card it is worth about one percent of the combined speed, and it costs a good deal more
// than that to keep. It is a second architecture, so every kernel is compiled a second time, and on
// a cold cache that compile is the larger part of startup - two identical discrete cards share one
// compiled binary, an integrated GPU never shares with anything. It is also autotuned like any other
// device, and autotune is measured work: on a slow hash a single compute unit turns that into
// seconds, on every run, long after the compile is cached.
//
// So leave it out when a discrete GPU is there to do the work instead. When it is the only GPU -
// an APU box, or Apple silicon, where the GPU is always unified memory - have_discrete stays false
// and nothing is skipped, so those machines are unaffected. An explicit -d is the user naming
// devices by hand and always wins over this.

static void backend_ctx_devices_skip_integrated (hashcat_ctx_t *hashcat_ctx)
{
  backend_ctx_t        *backend_ctx  = hashcat_ctx->backend_ctx;
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->backend_devices != NULL) return;

  bool have_discrete = false;

  for (int backend_devices_pos = 0; backend_devices_pos < backend_ctx->backend_devices_cnt; backend_devices_pos++)
  {
    const hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_pos];

    if (device_param->skipped         == true) continue;
    if (device_param->skipped_warning == true) continue;

    if (is_gpu_device (device_param) == false) continue;

    if (device_param->device_host_unified_memory == 1) continue;

    have_discrete = true;

    break;
  }

  if (have_discrete == false) return;

  int skipped_cnt = 0;

  bool skipped_here[DEVICES_MAX];

  for (int backend_devices_pos = 0; backend_devices_pos < backend_ctx->backend_devices_cnt; backend_devices_pos++)
  {
    skipped_here[backend_devices_pos] = false;
  }

  for (int backend_devices_pos = 0; backend_devices_pos < backend_ctx->backend_devices_cnt; backend_devices_pos++)
  {
    hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_pos];

    if (device_param->skipped         == true) continue;
    if (device_param->skipped_warning == true) continue;

    if (is_gpu_device (device_param) == false) continue;

    if (device_param->device_host_unified_memory == 0) continue;

    device_skip (device_param, NULL);

    if      (device_param->is_cuda   == true) backend_ctx->cuda_devices_active--;
    else if (device_param->is_hip    == true) backend_ctx->hip_devices_active--;
    #if defined (__APPLE__)
    else if (device_param->is_metal  == true) backend_ctx->metal_devices_active--;
    #endif
    else if (device_param->is_opencl == true) backend_ctx->opencl_devices_active--;

    backend_ctx->backend_devices_active--;

    skipped_here[backend_devices_pos] = true;

    skipped_cnt++;
  }

  if (skipped_cnt == 0) return;

  const bool say = (user_options->quiet == false) && (user_options->backend_info == 0);

  if (say == false) return;

  // -d names every device the run may use, so a list holding only the integrated GPU would drop the
  // discrete one along with it and leave the machine slower than it was. The list is what is running
  // now plus what was just disabled, in device order.

  char devices_list[(DEVICES_MAX * 4) + 1];

  int devices_list_len = 0;

  devices_list[0] = 0;

  for (int backend_devices_pos = 0; backend_devices_pos < backend_ctx->backend_devices_cnt; backend_devices_pos++)
  {
    const hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_pos];

    if (skipped_here[backend_devices_pos] == false)
    {
      if (device_param->skipped         == true) continue;
      if (device_param->skipped_warning == true) continue;
    }

    const char *sep = (devices_list_len == 0) ? "" : ",";

    devices_list_len += snprintf (devices_list + devices_list_len, sizeof (devices_list) - devices_list_len, "%s%d", sep, device_param->device_id + 1);
  }

  event_log_warning (hashcat_ctx, "An integrated GPU was found alongside a discrete GPU and has been disabled.");
  event_log_warning (hashcat_ctx, "It adds an architecture to compile for and a device to autotune, and returns very little speed for it.");
  event_log_warning (hashcat_ctx, "Use -d %s to enable it as well.", devices_list);
  event_log_warning (hashcat_ctx, NULL);
}

static bool is_same_device_type (const hc_device_param_t *src, const hc_device_param_t *dst)
{
  if (src->is_cuda   != dst->is_cuda)   return false;
  if (src->is_hip    != dst->is_hip)    return false;
  #if defined (__APPLE__)
  if (src->is_metal  != dst->is_metal)  return false;
  #endif
  if (src->is_opencl != dst->is_opencl) return false;

  if (strcmp (src->device_name, dst->device_name) != 0) return false;

  if (src->is_opencl == true)
  {
    if (strcmp (src->opencl_device_vendor,  dst->opencl_device_vendor)  != 0) return false;
    if (strcmp (src->opencl_device_version, dst->opencl_device_version) != 0) return false;
    if (strcmp (src->opencl_driver_version, dst->opencl_driver_version) != 0) return false;
  }

  if (src->device_processors         != dst->device_processors)         return false;
  // clocks can be different, but clocks should have no impact on workload tuning
  // if (src->device_maxclock_frequency != dst->device_maxclock_frequency) return false;
  if (src->device_maxworkgroup_size  != dst->device_maxworkgroup_size)  return false;

  // memory size can be different, depending on which gpu has a monitor connected
  // if (src->device_maxmem_alloc       != dst->device_maxmem_alloc)       return false;
  // if (src->device_global_mem         != dst->device_global_mem)         return false;

  if (src->sm_major != dst->sm_major) return false;
  if (src->sm_minor != dst->sm_minor) return false;

  if (src->kernel_exec_timeout != dst->kernel_exec_timeout) return false;

  return true;
}

static int ocl_check_dri (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx)
{
  #if defined (__linux__)

  // This check makes sense only if we're not root

  const uid_t uid = getuid ();

  if (uid == 0) return 0;

  // No GPU available! That's fine, so we don't need to check if we have access to it.

  if (hc_path_exist (dri_card0_path) == false) return 0;

  // Now we need to check if this an AMD vendor, because this is when the problems start

  FILE *fd_drm = fopen (drm_card0_vendor_path, "rb");

  if (fd_drm == NULL) return 0;

  u32 vendor = 0;

  if (fscanf (fd_drm, "0x%x", &vendor) != 1)
  {
    fclose (fd_drm);

    return 0;
  }

  fclose (fd_drm);

  if (vendor != 4098) return 0;

  // Now the problem is only with AMDGPU-PRO, not with oldschool AMD driver

  char buf[HCBUFSIZ_TINY] = { 0 };

  const ssize_t len = readlink (drm_card0_driver_path, buf, HCBUFSIZ_TINY - 1);

  if (len == -1) return 0;

  buf[len] = 0;

  if (strstr (buf, "amdgpu") == NULL) return 0;

  // Now do the real check

  FILE *fd_dri = fopen (dri_card0_path, "rb");

  if (fd_dri == NULL)
  {
    event_log_error (hashcat_ctx, "Cannot access %s: %m.", dri_card0_path);

    event_log_warning (hashcat_ctx, "This causes some drivers to crash when OpenCL is used!");
    event_log_warning (hashcat_ctx, "Adding your user to the \"video\" group usually fixes this problem:");
    event_log_warning (hashcat_ctx, "$ sudo usermod -a -G video $LOGNAME");
    event_log_warning (hashcat_ctx, NULL);

    return -1;
  }

  fclose (fd_dri);

  #endif // __linux__

  return 0;
}

static bool setup_backend_devices_filter (hashcat_ctx_t *hashcat_ctx, const char *backend_devices, int *backend_devices_filter)
{
  for (int i = 0; i < DEVICES_MAX; i++) backend_devices_filter[i] = 0;

  if (backend_devices == NULL) return true;

  // in this case opposite

  for (int i = 0; i < DEVICES_MAX; i++) backend_devices_filter[i] = 1;

  char *devices = hcstrdup (backend_devices);

  if (devices == NULL) return false;

  char *saveptr = NULL;

  char *next = strtok_r (devices, ",", &saveptr);

  do
  {
    const int backend_device_id = (const int) strtol (next, NULL, 10);

    if ((backend_device_id <= 0) || (backend_device_id >= DEVICES_MAX))
    {
      event_log_error (hashcat_ctx, "Invalid device_id %d specified.", backend_device_id);

      hcfree (devices);

      return false;
    }

    backend_devices_filter[backend_device_id - 1] = 0;

  } while ((next = strtok_r ((char *) NULL, ",", &saveptr)) != NULL);

  hcfree (devices);

  return true;
}

static bool setup_opencl_device_types_filter (hashcat_ctx_t *hashcat_ctx, const char *opencl_device_types, cl_device_type *out)
{
  const user_options_t *user_options = hashcat_ctx->user_options;

  // A device type that matches nothing refuses a run, which has nothing left to run on, but not the
  // listing: -I is a question about the machine and the answer is the devices that match, even when
  // those are none.
  //
  // The reason is still said, except where the listing emits JSON and a plain line would be read as
  // part of the document. bridge_units_info () is left out of that form for the same reason.

  const bool listing_only = (user_options->backend_info > 0);
  const bool say_reason   = (listing_only == false) || (user_options->machine_readable == false);

  cl_device_type opencl_device_types_filter = 0;

  if (opencl_device_types)
  {
    char *device_types = hcstrdup (opencl_device_types);

    if (device_types == NULL) return false;

    char *saveptr = NULL;

    char *next = strtok_r (device_types, ",", &saveptr);

    do
    {
      const int device_type = (const int) strtol (next, NULL, 10);

      // Device type 3 was the OpenCL accelerator card. Hardware of that kind is reached through an
      // assimilation bridge now, and a bridge is selected by the hash-mode, so there is nothing left
      // for -D to point at. Saying so beats accepting the number and selecting nothing.

      if (device_type == 3)
      {
        if (say_reason == true)
        {
          event_log_error (hashcat_ctx, "OpenCL device-type 3, the accelerator card, no longer exists.");

          event_log_warning (hashcat_ctx, "Hardware reached through an assimilation bridge is selected by the hash-mode, never by -D.");
          event_log_warning (hashcat_ctx, "-D 1 is CPU and -D 2 is GPU.");
          event_log_warning (hashcat_ctx, NULL);
        }

        if (listing_only == false)
        {
          hcfree (device_types);

          return false;
        }

        continue;
      }

      if (device_type < 1 || device_type > 2)
      {
        if (say_reason == true) event_log_error (hashcat_ctx, "Invalid OpenCL device-type %d specified.", device_type);

        if (listing_only == false)
        {
          hcfree (device_types);

          return false;
        }

        continue;
      }

      opencl_device_types_filter |= 1U << device_type;

    } while ((next = strtok_r (NULL, ",", &saveptr)) != NULL);

    hcfree (device_types);
  }
  else
  {
    /* no longer required with macOS 13.0
    #if defined (__APPLE__)

    if (is_apple_silicon () == true)
    {
      // With Apple's M1* use GPU only, because CPU device it is not recognized by OpenCL

      opencl_device_types_filter = CL_DEVICE_TYPE_GPU;
    }
    else
    {
      // With Apple Intel use CPU only, because GPU drivers are not reliable
      // The user can explicitly enable GPU by setting -D2

      //opencl_device_types_filter = CL_DEVICE_TYPE_ALL & ~CL_DEVICE_TYPE_GPU;
      opencl_device_types_filter = CL_DEVICE_TYPE_CPU;
    }

    #else

    #endif
    */

    // Do not use CPU by default, this often reduces GPU performance because
    // the CPU is too busy to handle GPU synchronization
    // Do not use FPGA/other by default, this is a rare case and we expect the users to enable this manually.
    // this is needed since Intel One API started to add FPGA emulated OpenCL device by default and it's just annoying.

    //opencl_device_types_filter = CL_DEVICE_TYPE_ALL & ~CL_DEVICE_TYPE_CPU;
    opencl_device_types_filter = CL_DEVICE_TYPE_GPU;
  }

  *out = opencl_device_types_filter;

  return true;
}

/*
static bool cuda_test_instruction (hashcat_ctx_t *hashcat_ctx, const int sm_major, const int sm_minor, const char *kernel_buf)
{
  nvrtcProgram program;

  if (hc_nvrtcCreateProgram (hashcat_ctx, &program, kernel_buf, "test_instruction", 0, NULL, NULL) == -1) return false;

  char *nvrtc_options[4];

  nvrtc_options[0] = "--restrict";
  nvrtc_options[1] = "--gpu-architecture";

  hc_asprintf (&nvrtc_options[2], "compute_%d", (device_param->sm_major * 10) + device_param->sm_minor);

  nvrtc_options[3] = NULL;

  backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  NVRTC_PTR *nvrtc = (NVRTC_PTR *) backend_ctx->nvrtc;

  const nvrtcResult NVRTC_err = nvrtc->nvrtcCompileProgram (program, 3, (const char * const *) nvrtc_options);

  hcfree (nvrtc_options[2]);

  size_t build_log_size = 0;

  hc_nvrtcGetProgramLogSize (hashcat_ctx, program, &build_log_size);

  if (NVRTC_err != NVRTC_SUCCESS)
  {
    char *build_log = (char *) hcmalloc (build_log_size + 1);

    if (hc_nvrtcGetProgramLog (hashcat_ctx, program, build_log) == -1) return false;

    puts (build_log);

    hcfree (build_log);

    hc_nvrtcDestroyProgram (hashcat_ctx, &program);

    return false;
  }

  size_t binary_size;

  if (hc_nvrtcGetPTXSize (hashcat_ctx, program, &binary_size) == -1) return false;

  char *binary = (char *) hcmalloc (binary_size);

  if (hc_nvrtcGetPTX (hashcat_ctx, program, binary) == -1)
  {
    hcfree (binary);

    return false;
  }

  CUDA_PTR *cuda = (CUDA_PTR *) backend_ctx->cuda;

  CUmodule cuda_module;

  const CUresult CU_err = cuda->cuModuleLoadDataEx (&cuda_module, binary, 0, NULL, NULL);

  if (CU_err != CUDA_SUCCESS)
  {
    hcfree (binary);

    return false;
  }

  hcfree (binary);

  if (hc_cuModuleUnload (hashcat_ctx, cuda_module) == -1) return false;

  if (hc_nvrtcDestroyProgram (hashcat_ctx, &program) == -1) return false;

  return true;
}
*/

static bool opencl_test_instruction (hashcat_ctx_t *hashcat_ctx, cl_context context, cl_device_id device, const char *kernel_buf)
{
  cl_program program;

  if (hc_clCreateProgramWithSource (hashcat_ctx, context, 1, &kernel_buf, NULL, &program) == -1) return false;

  backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  OCL_PTR *ocl = (OCL_PTR *) backend_ctx->ocl;

  #ifndef DEBUG
  int saved_stderr = suppress_stderr ();
  #endif

  const int CL_rc = ocl->clBuildProgram (program, 1, &device, NULL, NULL, NULL);

  #ifndef DEBUG
  restore_stderr (saved_stderr);
  #endif

  if (CL_rc != CL_SUCCESS)
  {
    #if defined (DEBUG)

    event_log_error (hashcat_ctx, "clBuildProgram(): %s", val2cstr_cl (CL_rc));

    size_t build_log_size = 0;

    hc_clGetProgramBuildInfo (hashcat_ctx, program, device, CL_PROGRAM_BUILD_LOG, 0, NULL, &build_log_size);

    char *build_log = (char *) hcmalloc (build_log_size + 1);

    hc_clGetProgramBuildInfo (hashcat_ctx, program, device, CL_PROGRAM_BUILD_LOG, build_log_size, build_log, NULL);

    build_log[build_log_size] = 0;

    puts (build_log);

    hcfree (build_log);

    #endif

    hc_clReleaseProgramPtr (hashcat_ctx, &program);

    return false;
  }

  if (hc_clReleaseProgramPtr (hashcat_ctx, &program) == -1) return false;

  return true;
}

bool read_kernel_binary (hashcat_ctx_t *hashcat_ctx, const char *kernel_file, size_t *kernel_lengths, char **kernel_sources)
{
  HCFILE fp;

  if (hc_fopen (&fp, kernel_file, "rb") == true)
  {
    struct stat st;

    if (stat (kernel_file, &st))
    {
      hc_fclose (&fp);

      return false;
    }

    const size_t klen = st.st_size;

    char *buf = (char *) hcmalloc (klen + 1);

    size_t num_read = hc_fread (buf, sizeof (char), klen, &fp);

    hc_fclose (&fp);

    if (num_read != klen)
    {
      event_log_error (hashcat_ctx, "%s: %s", kernel_file, strerror (errno));

      hcfree (buf);

      return false;
    }

    buf[klen] = 0;

    kernel_lengths[0] = klen;

    kernel_sources[0] = buf;
  }
  else
  {
    event_log_error (hashcat_ctx, "%s: %s", kernel_file, strerror (errno));

    return false;
  }

  return true;
}

// A compiled kernel is only valid for the source it was compiled from, and the key it is cached under
// described the device, the driver and the build options but nothing about that source. Editing a .cl
// file therefore left the key unchanged, every device went on loading the binary that was compiled
// before the edit, and nothing on screen said so. The digests below put the source into the key.
//
// A kernel source includes nothing but inc_ files besides itself, so a digest of the file being
// compiled plus a digest of everything else in the kernel directory covers all of it.

static u64 kernel_file_chksum (const char *kernel_file)
{
  HCFILE fp;

  if (hc_fopen (&fp, kernel_file, "rb") == false) return 0;

  struct stat st;

  if (stat (kernel_file, &st))
  {
    hc_fclose (&fp);

    return 0;
  }

  const size_t klen = st.st_size;

  char *buf = (char *) hccalloc (klen + 1, sizeof (char));

  const size_t num_read = hc_fread (buf, sizeof (char), klen, &fp);

  hc_fclose (&fp);

  if (num_read != klen)
  {
    hcfree (buf);

    return 0;
  }

  const u64 chksum = paw64 (buf, klen, 0);

  hcfree (buf);

  return chksum;
}

static bool kernel_shared_chksum (const char *kernel_dir, u64 *out)
{
  char **files = scan_directory (kernel_dir);

  if (files == NULL) return false;

  u64 chksum = 0;

  for (int i = 0; files[i] != NULL; i++)
  {
    char *name = filename_from_filepath (files[i]);

    // The per hash-mode kernels are named after the kern_type they serve, and the one that is compiled
    // is hashed on its own. Everything left is shared by every kernel and belongs in here.
    //
    // The per file digests are added rather than chained, so the order in which the directory hands
    // the files over does not reach the result.

    const bool is_mode_kernel = ((name[0] == 'm') && (name[1] >= '0') && (name[1] <= '9'));

    if (is_mode_kernel == false) chksum += kernel_file_chksum (files[i]);

    hcfree (files[i]);
  }

  hcfree (files);

  *out = chksum;

  return true;
}

// The cache directory belongs to the user, not to one run, so two hashcat processes on the same host
// share it. Writing the kernel in place gave a reader a window in which to see it half written: the
// "wb" open truncates before any lock is taken, and read_kernel_binary () takes no lock at all, so a
// second process could stat a partial size and load a truncated binary.
//
// We write to a name of our own and rename it into place instead. A rename is atomic, so a reader
// sees either the whole previous file or the whole new one, and no lock is needed on either side.

// A cache that cannot be written costs a rebuild on the next start and nothing else, because the
// kernel built here is used either way. So the run goes on and the reason is reported once. Stopping
// was the old behaviour, and it reported the build as failed when only the cache write had.

static void write_kernel_binary_warn (hashcat_ctx_t *hashcat_ctx, const char *file, const char *reason)
{
  static bool warned = false;

  if (warned == true) return;

  warned = true;

  event_log_warning (hashcat_ctx, "Cannot write the kernel cache file %s: %s", file, reason);
  event_log_warning (hashcat_ctx, "Kernels are built again on every start until the cache directory is writable. See --cache-path.");
  event_log_warning (hashcat_ctx, NULL);
}

static bool write_kernel_binary (hashcat_ctx_t *hashcat_ctx, const char *kernel_file, char *binary, size_t binary_size)
{
  if (binary_size > 0)
  {
    // The kernel path is built in KERNEL_PATH_SZ bytes of its own, and the suffix adds twenty one on
    // top, so the room here is the one plus the other. Sized to KERNEL_PATH_SZ alone it would truncate
    // a deep --cache-path, and two kernels cut to the same temporary name is the collision this suffix
    // is here to avoid.

    char tmp_file[KERNEL_PATH_SZ + 32];

    snprintf (tmp_file, sizeof (tmp_file), "%s.tmp.%016" PRIx64, kernel_file, hc_tmp_tag ());

    HCFILE fp;

    if (hc_fopen (&fp, tmp_file, "wb") == false)
    {
      const int   open_errno  = errno;
      const char *open_reason = hc_fopen_strerror ();

      // The kernels directory is created at startup without a check, so on a cache path that does
      // not allow it the open fails with "No such file or directory". Name the directory instead.

      char dir[KERNEL_PATH_SZ + 32];

      snprintf (dir, sizeof (dir), "%s", tmp_file);

      const size_t dir_len = strlen (dir);

      for (size_t i = dir_len; i > 0; i--)
      {
        if ((dir[i - 1] != '/') && (dir[i - 1] != '\\')) continue;

        dir[i - 1] = 0;

        break;
      }

      if ((open_errno == ENOENT) && (hc_path_is_directory (dir) == false))
      {
        write_kernel_binary_warn (hashcat_ctx, kernel_file, "its directory does not exist and could not be created");
      }
      else
      {
        write_kernel_binary_warn (hashcat_ctx, kernel_file, open_reason);
      }

      return true;
    }

    const size_t put = hc_fwrite (binary, sizeof (char), binary_size, &fp);

    hc_fflush (&fp);

    hc_fclose (&fp);

    if (put != binary_size)
    {
      write_kernel_binary_warn (hashcat_ctx, kernel_file, strerror (errno));

      remove (tmp_file);

      return true;
    }

    // rename () refuses an existing target on Windows, where POSIX replaces it silently. The gap
    // this opens only makes a reader miss the cache and build for itself, which is safe.

    #if defined (_WIN)
    remove (kernel_file);
    #endif

    if (rename (tmp_file, kernel_file) != 0)
    {
      write_kernel_binary_warn (hashcat_ctx, kernel_file, strerror (errno));

      remove (tmp_file);

      return true;
    }
  }

  return true;
}

// Whether this hash mode wants its candidate upper or lower cased, in the form the kernel reads.
// Kept beside the kernel naming because both are "what does this mode make the device engine compile".

static u32 pcfg_pt_case (const hashconfig_t *hashconfig)
{
  if (hashconfig->opts_type & OPTS_TYPE_PT_UPPER) return 1;
  if (hashconfig->opts_type & OPTS_TYPE_PT_LOWER) return 2;

  return 0;
}

// Whether the rule engine goes inside the device engine's kernel. Rules used to hand the run to the
// host engine, which gives up the cell along with it, so they are applied where the candidate is
// made instead. The kernel that does it is a different kernel built from the same file,
// which is why this reaches the build options and the cache key both.

static u32 pcfg_dev_rules (const user_options_t *user_options)
{
  if (user_options->rp_files_cnt > 0) return 1;
  if (user_options->rp_gen > 0) return 1;

  return 0;
}

// A kernel path that filled its buffer was cut to fit, and what follows is a read that fails or a
// build that fails, naming a file which looks plausible. Both messages then point at the kernel,
// which is the one thing that is not wrong, so the install path is named here instead.

bool kernel_path_fits (hashcat_ctx_t *hashcat_ctx, const char *path)
{
  if (strlen (path) < KERNEL_PATH_SZ - 1) return true;

  event_log_error (hashcat_ctx, "A kernel path did not fit in %d bytes and was cut short:", KERNEL_PATH_SZ);
  event_log_error (hashcat_ctx, "%s", path);
  event_log_error (hashcat_ctx, NULL);

  event_log_warning (hashcat_ctx, "The kernel is fine. What is too long is the path it is under. A cut path loses the");
  event_log_warning (hashcat_ctx, "end of the checksum that tells one device and one set of build options from another,");
  event_log_warning (hashcat_ctx, "so two different builds could come to share a cache entry.");
  event_log_warning (hashcat_ctx, "Install hashcat somewhere shorter. On a POSIX system the cache path can also be moved");
  event_log_warning (hashcat_ctx, "with XDG_CACHE_HOME and the profile path with XDG_DATA_HOME.");
  event_log_warning (hashcat_ctx, NULL);

  return false;
}

void generate_source_kernel_filename (const bool slow_candidates, const u32 attack_exec, const u32 attack_kern, const u32 kern_type, const u32 opti_type, char *shared_dir, char *source_file)
{
  if (opti_type & OPTI_TYPE_OPTIMIZED_KERNEL)
  {
    if (attack_exec == ATTACK_EXEC_INSIDE_KERNEL)
    {
      if (slow_candidates == true)
      {
        snprintf (source_file, KERNEL_PATH_SZ, "%s/OpenCL/m%05d_a0-optimized.cl", shared_dir, (int) kern_type);
      }
      else
      {
        if (attack_kern == ATTACK_KERN_STRAIGHT)
          snprintf (source_file, KERNEL_PATH_SZ, "%s/OpenCL/m%05d_a0-optimized.cl", shared_dir, (int) kern_type);
        // 43 modes ship an _a4-optimized.cl, from when -a 4 gained a device engine on the modes that
        // have only an optimized kernel. A mode without one never reaches this arm, because
        // generic_instance_init () refuses -O there and says to run without it.
        //
        // Those files export _mxx and _sxx rather than the length split names, which is why the
        // kern_bits decision has to come after the feed has set attack_kern. Taken any earlier it
        // names _s04, and the entry point lookup fails on a file that is otherwise correct.

        else if (attack_kern == ATTACK_KERN_PCFG)
          snprintf (source_file, KERNEL_PATH_SZ, "%s/OpenCL/m%05d_a4-optimized.cl", shared_dir, (int) kern_type);
        else if (attack_kern == ATTACK_KERN_COMBI)
          snprintf (source_file, KERNEL_PATH_SZ, "%s/OpenCL/m%05d_a1-optimized.cl", shared_dir, (int) kern_type);
        else if (attack_kern == ATTACK_KERN_BF)
          snprintf (source_file, KERNEL_PATH_SZ, "%s/OpenCL/m%05d_a3-optimized.cl", shared_dir, (int) kern_type);
        else if (attack_kern == ATTACK_KERN_NONE)
          snprintf (source_file, KERNEL_PATH_SZ, "%s/OpenCL/m%05d_a0-optimized.cl", shared_dir, (int) kern_type);
      }
    }
    else
    {
      snprintf (source_file, KERNEL_PATH_SZ, "%s/OpenCL/m%05d-optimized.cl", shared_dir, (int) kern_type);
    }
  }
  else
  {
    if (attack_exec == ATTACK_EXEC_INSIDE_KERNEL)
    {
      if (slow_candidates == true)
      {
        snprintf (source_file, KERNEL_PATH_SZ, "%s/OpenCL/m%05d_a0-pure.cl", shared_dir, (int) kern_type);
      }
      else
      {
        if (attack_kern == ATTACK_KERN_STRAIGHT)
          snprintf (source_file, KERNEL_PATH_SZ, "%s/OpenCL/m%05d_a0-pure.cl", shared_dir, (int) kern_type);
        else if (attack_kern == ATTACK_KERN_PCFG)
          snprintf (source_file, KERNEL_PATH_SZ, "%s/OpenCL/m%05d_a4-pure.cl", shared_dir, (int) kern_type);
        else if (attack_kern == ATTACK_KERN_COMBI)
          snprintf (source_file, KERNEL_PATH_SZ, "%s/OpenCL/m%05d_a1-pure.cl", shared_dir, (int) kern_type);
        else if (attack_kern == ATTACK_KERN_BF)
          snprintf (source_file, KERNEL_PATH_SZ, "%s/OpenCL/m%05d_a3-pure.cl", shared_dir, (int) kern_type);
        else if (attack_kern == ATTACK_KERN_NONE)
          snprintf (source_file, KERNEL_PATH_SZ, "%s/OpenCL/m%05d_a0-pure.cl", shared_dir, (int) kern_type);
      }
    }
    else
    {
      snprintf (source_file, KERNEL_PATH_SZ, "%s/OpenCL/m%05d-pure.cl", shared_dir, (int) kern_type);
    }
  }
}

void generate_cached_kernel_filename (const bool slow_candidates, const u32 attack_exec, const u32 attack_kern, const u32 kern_type, const u32 opti_type, char *cache_dir, const char *device_name_chksum, char *cached_file, bool is_metal)
{
  if (opti_type & OPTI_TYPE_OPTIMIZED_KERNEL)
  {
    if (attack_exec == ATTACK_EXEC_INSIDE_KERNEL)
    {
      if (slow_candidates == true)
      {
        snprintf (cached_file, KERNEL_PATH_SZ, "%s/kernels/m%05d_a0-optimized.%s.%s", cache_dir, (int) kern_type, device_name_chksum, (is_metal == true) ? "metallib" : "kernel");
      }
      else
      {
        if (attack_kern == ATTACK_KERN_STRAIGHT)
          snprintf (cached_file, KERNEL_PATH_SZ, "%s/kernels/m%05d_a0-optimized.%s.%s", cache_dir, (int) kern_type, device_name_chksum, (is_metal == true) ? "metallib" : "kernel");
        // 43 modes ship an _a4-optimized.cl, from when -a 4 gained a device engine on the modes that
        // have only an optimized kernel. A mode without one never reaches this arm, because
        // generic_instance_init () refuses -O there and says to run without it.
        //
        // Those files export _mxx and _sxx rather than the length split names, which is why the
        // kern_bits decision has to come after the feed has set attack_kern. Taken any earlier it
        // names _s04, and the entry point lookup fails on a file that is otherwise correct.

        else if (attack_kern == ATTACK_KERN_PCFG)
          snprintf (cached_file, KERNEL_PATH_SZ, "%s/kernels/m%05d_a4-optimized.%s.%s", cache_dir, (int) kern_type, device_name_chksum, (is_metal == true) ? "metallib" : "kernel");
        else if (attack_kern == ATTACK_KERN_COMBI)
          snprintf (cached_file, KERNEL_PATH_SZ, "%s/kernels/m%05d_a1-optimized.%s.%s", cache_dir, (int) kern_type, device_name_chksum, (is_metal == true) ? "metallib" : "kernel");
        else if (attack_kern == ATTACK_KERN_BF)
          snprintf (cached_file, KERNEL_PATH_SZ, "%s/kernels/m%05d_a3-optimized.%s.%s", cache_dir, (int) kern_type, device_name_chksum, (is_metal == true) ? "metallib" : "kernel");
        else if (attack_kern == ATTACK_KERN_NONE)
          snprintf (cached_file, KERNEL_PATH_SZ, "%s/kernels/m%05d_a0-optimized.%s.%s", cache_dir, (int) kern_type, device_name_chksum, (is_metal == true) ? "metallib" : "kernel");
      }
    }
    else
    {
      snprintf (cached_file, KERNEL_PATH_SZ, "%s/kernels/m%05d-optimized.%s.%s", cache_dir, (int) kern_type, device_name_chksum, (is_metal == true) ? "metallib" : "kernel");
    }
  }
  else
  {
    if (attack_exec == ATTACK_EXEC_INSIDE_KERNEL)
    {
      if (slow_candidates == true)
      {
        snprintf (cached_file, KERNEL_PATH_SZ, "%s/kernels/m%05d_a0-pure.%s.%s", cache_dir, (int) kern_type, device_name_chksum, (is_metal == true) ? "metallib" : "kernel");
      }
      else
      {
        if (attack_kern == ATTACK_KERN_STRAIGHT)
          snprintf (cached_file, KERNEL_PATH_SZ, "%s/kernels/m%05d_a0-pure.%s.%s", cache_dir, (int) kern_type, device_name_chksum, (is_metal == true) ? "metallib" : "kernel");
        else if (attack_kern == ATTACK_KERN_PCFG)
          snprintf (cached_file, KERNEL_PATH_SZ, "%s/kernels/m%05d_a4-pure.%s.%s", cache_dir, (int) kern_type, device_name_chksum, (is_metal == true) ? "metallib" : "kernel");
        else if (attack_kern == ATTACK_KERN_COMBI)
          snprintf (cached_file, KERNEL_PATH_SZ, "%s/kernels/m%05d_a1-pure.%s.%s", cache_dir, (int) kern_type, device_name_chksum, (is_metal == true) ? "metallib" : "kernel");
        else if (attack_kern == ATTACK_KERN_BF)
          snprintf (cached_file, KERNEL_PATH_SZ, "%s/kernels/m%05d_a3-pure.%s.%s", cache_dir, (int) kern_type, device_name_chksum, (is_metal == true) ? "metallib" : "kernel");
        else if (attack_kern == ATTACK_KERN_NONE)
          snprintf (cached_file, KERNEL_PATH_SZ, "%s/kernels/m%05d_a0-pure.%s.%s", cache_dir, (int) kern_type, device_name_chksum, (is_metal == true) ? "metallib" : "kernel");
      }
    }
    else
    {
      snprintf (cached_file, KERNEL_PATH_SZ, "%s/kernels/m%05d-pure.%s.%s", cache_dir, (int) kern_type, device_name_chksum, (is_metal == true) ? "metallib" : "kernel");
    }
  }
}

void generate_source_kernel_shared_filename (char *shared_dir, char *source_file)
{
  snprintf (source_file, KERNEL_PATH_SZ, "%s/OpenCL/shared.cl", shared_dir);
}

void generate_cached_kernel_shared_filename (char *cache_dir, const char *device_name_chksum_amp_mp, char *cached_file, bool is_metal)
{
  snprintf (cached_file, KERNEL_PATH_SZ, "%s/kernels/shared.%s.%s", cache_dir, device_name_chksum_amp_mp, (is_metal == true) ? "metallib" : "kernel");
}

void generate_source_kernel_mp_filename (const u32 opti_type, const u64 opts_type, char *shared_dir, char *source_file)
{
  if ((opti_type & OPTI_TYPE_BRUTE_FORCE) && (opts_type & OPTS_TYPE_PT_GENERATE_BE))
  {
    snprintf (source_file, KERNEL_PATH_SZ, "%s/OpenCL/markov_be.cl", shared_dir);
  }
  else
  {
    snprintf (source_file, KERNEL_PATH_SZ, "%s/OpenCL/markov_le.cl", shared_dir);
  }
}

void generate_cached_kernel_mp_filename (const u32 opti_type, const u64 opts_type, char *cache_dir, const char *device_name_chksum_amp_mp, char *cached_file, bool is_metal)
{
  if ((opti_type & OPTI_TYPE_BRUTE_FORCE) && (opts_type & OPTS_TYPE_PT_GENERATE_BE))
  {
    snprintf (cached_file, KERNEL_PATH_SZ, "%s/kernels/markov_be.%s.%s", cache_dir, device_name_chksum_amp_mp, (is_metal == true) ? "metallib" : "kernel");
  }
  else
  {
    snprintf (cached_file, KERNEL_PATH_SZ, "%s/kernels/markov_le.%s.%s", cache_dir, device_name_chksum_amp_mp, (is_metal == true) ? "metallib" : "kernel");
  }
}

void generate_source_kernel_amp_filename (const u32 attack_kern, char *shared_dir, char *source_file)
{
  snprintf (source_file, KERNEL_PATH_SZ, "%s/OpenCL/amp_a%u.cl", shared_dir, attack_kern);
}

void generate_cached_kernel_amp_filename (const u32 attack_kern, char *cache_dir, const char *device_name_chksum_amp_mp, char *cached_file, bool is_metal)
{
  snprintf (cached_file, KERNEL_PATH_SZ, "%s/kernels/amp_a%u.%s.%s", cache_dir, attack_kern, device_name_chksum_amp_mp, (is_metal == true) ? "metallib" : "kernel");
}

int gidd_to_pw_t (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u64 gidd, pw_t *pw)
{
  // The index first, because it is about to become an offset into device memory and nothing else
  // checks it. Everything the copy below brings back is checked, and where it was read from was not:
  // an index past the end of the buffer reads memory this run does not own, and the driver answers
  // that with an illegal access rather than with an error. It sits in front of the bind so that
  // refusing one costs nothing to balance.

  if (gidd >= (device_param->size_pws_idx / sizeof (pw_idx_t))) return -1;

  // One exit, because the bind above it is a push on CUDA and every path out has to balance it. The
  // checks below reject rather than clamp, so there are several of them.

  if (hc_dev_bind (hashcat_ctx, device_param) == -1) return -1;

  int rc = 0;

  pw_idx_t pw_idx;

  pw_idx.off = 0;
  pw_idx.cnt = 0;
  pw_idx.len = 0;

  if (hc_dev_memcpy_d2h (hashcat_ctx, device_param, &pw_idx, device_param->d_buf[HC_DEV_BUF_PWS_IDX], gidd * sizeof (pw_idx_t), sizeof (pw_idx_t)) == -1) rc = -1;

  if (rc == 0)
  {
    if (hc_dev_synchronize (hashcat_ctx, device_param) == -1) rc = -1;
  }

  const u32 off = pw_idx.off;
  const u32 cnt = pw_idx.cnt;
  const u32 len = pw_idx.len;

  // Everything above came out of device memory, and cnt is about to be used as the length of a copy
  // INTO pw->i, which holds exactly 64 words. Nothing guarantees what was read is a candidate this
  // run put there: the status display asks for one from its own thread while the cracking thread is
  // uploading the next batch over the top of it, and a torn read gives an arbitrary cnt.
  //
  // Unbounded, that is not a wrong candidate on the status line, it is a DMA write of cnt * 4 bytes
  // into a 256 byte buffer. On an AMD card it shows up as a page fault storm from SDMA0 and takes the
  // whole context down with an illegal memory access.
  //
  // So an index that cannot be one of ours is refused rather than clamped. Clamping would hand back a
  // candidate assembled from whatever the buffer happened to hold, and the caller has no way to tell
  // that from a real one.

  const u32 cnt_max  = (u32) (sizeof (pw->i) / sizeof (u32));
  const u64 comp_max = device_param->size_pws_comp / sizeof (u32);

  if (cnt > cnt_max) rc = -1;
  if (len > PW_MAX)  rc = -1;

  if (((u64) off + (u64) cnt) > comp_max) rc = -1;

  if ((rc == 0) && (cnt > 0))
  {
    if (hc_dev_memcpy_d2h (hashcat_ctx, device_param, pw->i, device_param->d_buf[HC_DEV_BUF_PWS_COMP_BUF], off * sizeof (u32), cnt * sizeof (u32)) == -1) rc = -1;

    if (rc == 0)
    {
      if (hc_dev_synchronize (hashcat_ctx, device_param) == -1) rc = -1;
    }
  }

  if (rc == 0)
  {
    for (u32 i = cnt; i < 64; i++)
    {
      pw->i[i] = 0;
    }

    pw->pw_len = len;
  }

  if (hc_dev_unbind (hashcat_ctx, device_param) == -1) rc = -1;

  return rc;
}

// The same candidate from the host copy of the batch being launched. The device copy above waits for
// the kernel that is running, so the status display, which asks from its own thread, was held back for
// up to a whole launch. The host copy is what was uploaded, and build_plain () only reads it where the
// device did not build the base words itself.

// hcwl: the staged buffers hold the container, not per-word candidates. pws_comp is the compressed
// front-coded stream and pws_idx is a per-block directory (off: byte offset into the stream, cnt: words
// in the block, len: the block's first word as a staged index). A cracked candidate names a word by its
// index within this launch's emitted window, so map that to its staged word, find the block it sits in,
// and decode forward to it. This is what lets the device decode and fused paths report a plaintext.

static int gidd_to_pw_t_hcwl (const hc_device_param_t *device_param, const u64 gidd, pw_t *pw)
{
  const u8       *stream  = (const u8 *) device_param->pws_comp;
  const pw_idx_t *dir     = device_param->pws_idx;
  const u64       nblocks = device_param->hcwl_nblocks;

  if (stream == NULL || dir == NULL || nblocks == 0) return -1;

  const u64 staged = device_param->hcwl_emit_lo + gidd;

  // Largest block b with dir[b].len <= staged. Blocks are contiguous and ordered by first staged word.

  u64 lo = 0;
  u64 hi = nblocks;

  while (lo < hi)
  {
    const u64 mid = lo + ((hi - lo) / 2);

    if ((u64) dir[mid].len <= staged) lo = mid + 1;
    else                              hi = mid;
  }

  if (lo == 0) return -1;

  const u64 b      = lo - 1;
  const u64 within = staged - (u64) dir[b].len;

  if (within >= (u64) dir[b].cnt) return -1;

  // Decode forward within + 1 words from the block, carrying the front-coding prefix chain.

  u64 off = dir[b].off;

  u8  prev[HCWL_MAXW + 1];
  u8  cur[HCWL_MAXW + 1];
  u32 prevlen = 0;
  u32 len     = 0;

  for (u64 i = 0; i <= within; i++)
  {
    off = hcwl_decode_word (stream, off, device_param->hcwl_comp_bytes, 1, prev, &prevlen, cur, &len);
  }

  for (int i = 0; i < 64; i++) pw->i[i] = 0;

  u8 *dst = (u8 *) pw->i;

  for (u32 i = 0; i < len; i++) dst[i] = cur[i];

  pw->pw_len = len;

  return 0;
}

int gidd_to_pw_t_host (const hc_device_param_t *device_param, const u64 gidd, pw_t *pw)
{
  if (device_param->hcwl_active == true)
  {
    return gidd_to_pw_t_hcwl (device_param, gidd, pw);
  }

  const pw_idx_t *pws_idx  = device_param->pws_idx;
  const u32      *pws_comp = device_param->pws_comp;

  if (pws_idx  == NULL) return -1;
  if (pws_comp == NULL) return -1;

  // Bounded by the size of the buffer, as the device copy is, and not by the batch count, which the
  // slow candidates path leaves at zero while its batch runs. The checks below keep a read of a batch
  // that is being swapped inside the buffers.

  if (gidd >= (device_param->size_pws_idx / sizeof (pw_idx_t))) return -1;

  const pw_idx_t pw_idx = pws_idx[gidd];

  const u32 cnt_max  = (u32) (sizeof (pw->i) / sizeof (u32));
  const u64 comp_max = device_param->size_pws_comp / sizeof (u32);

  if (pw_idx.cnt > cnt_max) return -1;
  if (pw_idx.len > PW_MAX)  return -1;

  if (((u64) pw_idx.off + (u64) pw_idx.cnt) > comp_max) return -1;

  for (u32 i = 0; i < pw_idx.cnt; i++) pw->i[i] = pws_comp[pw_idx.off + i];

  for (u32 i = pw_idx.cnt; i < 64; i++) pw->i[i] = 0;

  pw->pw_len = pw_idx.len;

  return 0;
}

// A launch is a chain of host steps around one device step and the steps are spread over several
// files, so the split can only be seen by accumulating them in one place. The numbers are read as
// proportions of a whole launch, which is why they are summed rather than sampled.
//
// Diagnostic only: the buckets are shared by every device thread without a lock, so a run with more
// than one unit adds their times together instead of separating them.


// Set once from --pipeline-stats when the backend starts, so the accounting below stays callable
// from the device paths, which carry a device rather than the whole context. HASHCAT_PIPE still
// works, because it was the only way in before there was a flag.

static bool g_pipe_flag = false;
static bool g_pipe_json = false;

void pipe_enable (const bool enabled, const bool json)
{
  g_pipe_flag = enabled;
  g_pipe_json = json;
}

static bool pipe_enabled (void)
{
  static int cache = -1;

  if (g_pipe_flag == true) return true;

  return hc_env_flag ("HASHCAT_PIPE", &cache);
}

// How many launches between reports. HASHCAT_PIPE=1 keeps the fifty it always used, and any larger
// value is that many launches instead.
//
// Fifty is a lot of launches when one of them is slow. A bridge unit on an expensive hash can take
// seconds per launch, so the first report lands several minutes in, and the whole point of the
// instrument is to answer a question quickly. It is a diagnostic, so the interval is the user's.

static u64 pipe_every (void)
{
  static u64 every = 0;

  if (every == 0)
  {
    const char *env = getenv ("HASHCAT_PIPE");

    every = 50;

    if (env)
    {
      const int want = atoi (env);

      if (want > 1) every = (u64) want;
    }
  }

  return every;
}

void pipe_mark (hc_timer_t *timer)
{
  if (pipe_enabled () == false) return;

  hc_timer_set (timer);
}

void pipe_acc (hc_device_param_t *device_param, const pipe_slot_t slot, hc_timer_t *timer)
{
  if (pipe_enabled () == false) return;

  device_param->pipe_msec[slot] += hc_timer_get (*timer);

  hc_timer_set (timer);
}

// What the stages in the total have claimed so far, PIPE_OTHER aside, because working PIPE_OTHER out
// is what this is for.

static double pipe_booked (const hc_device_param_t *device_param)
{
  double booked = 0;

  for (int i = PIPE_TOTAL_FIRST; i < PIPE_TOTAL_END; i++)
  {
    if (i == PIPE_OTHER) continue;

    booked += device_param->pipe_msec[i];
  }

  return booked;
}

// Page locked only when every slot is, because a refusal is answered slot by slot.

static bool pipe_cells_pinned (const hc_device_param_t *device_param)
{
  for (int slot_pos = 0; slot_pos < PW_PIPE_SLOTS; slot_pos++)
  {
    if (device_param->pws_slot[slot_pos].pcfg_cells_pinned == false) return false;
  }

  return true;
}

void pipe_launch_done (hc_device_param_t *device_param, const u64 cands)
{
  if (pipe_enabled () == false) return;

  device_param->pipe_launches++;
  device_param->pipe_cands += cands;

  // The clock starts with the first launch rather than with the first report, and remembers what the
  // stages had claimed by then, or the two would cover different windows: a clock that starts at the
  // report is short by every launch before it, and the subtraction below then reads zero on a device
  // whose stages are busy. What the first launch itself did not book is outside both, which is where
  // the warm up belongs.

  if (device_param->pipe_wall_set == false)
  {
    hc_timer_set (&device_param->pipe_wall);

    device_param->pipe_wall_base = pipe_booked (device_param);
    device_param->pipe_wall_set  = true;
  }

  if ((device_param->pipe_launches % pipe_every ()) != 0) return;

  static const char *names[PIPE_SLOTS] = { "feed", "copy", "init", "xfer", "launch", "comp", "wait", "other", "sort", "cells", "pwsio", "decomp", "sync" };

  // feed is left out of the total because it runs on the producer thread, and the five shares after
  // other are left out because they are inside copy rather than beside it. See pipe_slot_t for both.

  // The stages are bracketed one at a time, so anything between two of them is dropped rather than
  // booked, and a report that is only their sum cannot say so. Measuring the launches against a clock
  // of their own is what turns that silence into a number, and today it holds the slow hash loop, the
  // hooks and both bridge paths.
  //
  // The clock is never restarted and the residue is assigned rather than accumulated, because every
  // figure the report prints is a running total. The sum it is measured against leaves PIPE_OTHER out,
  // or it would be measured against itself.

  const double wall   = hc_timer_get (device_param->pipe_wall);
  const double booked = pipe_booked (device_param) - device_param->pipe_wall_base;

  device_param->pipe_msec[PIPE_OTHER] = (wall > booked) ? wall - booked : 0;

  double total = 0;

  for (int i = PIPE_TOTAL_FIRST; i < PIPE_TOTAL_END; i++) total += device_param->pipe_msec[i];

  if (total <= 0.0) return;

  const double copy_ms = device_param->pipe_msec[PIPE_COPY];

  if (g_pipe_json == true)
  {
    json_ctx_t js;

    json_init (&js, stderr);

    char numbuf[32];

    json_object_begin (&js);

    json_kv_uint (&js, "device", device_param->device_id + 1);
    json_kv_uint (&js, "launches", device_param->pipe_launches);

    snprintf (numbuf, sizeof (numbuf), "%.3f", total);
    json_key (&js, "total_ms");
    json_raw (&js, numbuf);

    json_key (&js, "stages");
    json_object_begin (&js);

    for (int i = 0; i < PIPE_SLOTS; i++)
    {
      const double per_launch = device_param->pipe_msec[i] / (double) device_param->pipe_launches;

      json_key (&js, names[i]);
      json_object_begin (&js);

      snprintf (numbuf, sizeof (numbuf), "%.3f", device_param->pipe_msec[i]);
      json_key (&js, "ms");
      json_raw (&js, numbuf);

      // feed is not in the total, because it runs ahead of the launch rather than inside it, so it
      // has no share of the critical path to quote. Its time and its per launch cost still matter.

      if (i == PIPE_FEED)
      {
        snprintf (numbuf, sizeof (numbuf), "%.4f", per_launch);
        json_key (&js, "per_launch_ms");
        json_raw (&js, numbuf);

        // On the critical path where the producer has no thread of its own. See pipe_serial.

        json_kv_bool (&js, "in_critical_path", device_param->pipe_serial);
      }

      // A sub-stage is quoted against the copy it sits inside, not against the total, because a share
      // of the total would read as if it were beside copy rather than part of it.

      else if (i >= PIPE_TOTAL_END)
      {
        snprintf (numbuf, sizeof (numbuf), "%.2f", (copy_ms > 0.0) ? 100.0 * device_param->pipe_msec[i] / copy_ms : 0.0);
        json_key (&js, "percent_of_copy");
        json_raw (&js, numbuf);

        snprintf (numbuf, sizeof (numbuf), "%.4f", per_launch);
        json_key (&js, "per_launch_ms");
        json_raw (&js, numbuf);

        json_kv_string (&js, "counted_in", "copy");
      }
      else
      {
        snprintf (numbuf, sizeof (numbuf), "%.2f", 100.0 * device_param->pipe_msec[i] / total);
        json_key (&js, "percent");
        json_raw (&js, numbuf);

        snprintf (numbuf, sizeof (numbuf), "%.4f", per_launch);
        json_key (&js, "per_launch_ms");
        json_raw (&js, numbuf);
      }

      json_object_end (&js);
    }

    json_object_end (&js);

    json_kv_bool (&js, "cells_pinned", pipe_cells_pinned (device_param));

    snprintf (numbuf, sizeof (numbuf), "%.0f", (double) device_param->pipe_cands / (total / 1000.0));
    json_key (&js, "effective_hs");
    json_raw (&js, numbuf);

    json_kv_uint (&js, "peak_rss", hc_peak_rss ());

    json_object_end (&js);

    fputc ('\n', stderr);

    return;
  }

  fprintf (stderr, "[host] device #%u, %" PRIu64 " launches, %.0f ms total", device_param->device_id + 1, device_param->pipe_launches, total);

  for (int i = 0; i < PIPE_TOTAL_END; i++)
  {
    // feed sits outside the total for the same reason it sits outside the critical path, so quoting
    // it a share of that total is how it ended up reading as more than all of it.

    if (i == PIPE_FEED)
    {
      fprintf (stderr, ", %s %.0f (%s, %.2f ms)", names[i], device_param->pipe_msec[i], (device_param->pipe_serial == true) ? "inside wait" : "ahead", device_param->pipe_msec[i] / (double) device_param->pipe_launches);

      continue;
    }

    fprintf (stderr, ", %s %.0f (%.1f%%, %.2f ms)", names[i], device_param->pipe_msec[i], 100.0 * device_param->pipe_msec[i] / total, device_param->pipe_msec[i] / (double) device_param->pipe_launches);
  }

  fprintf (stderr, ", cells_pinned %s, effective %.0f H/s, peak %.0f MB\n", (pipe_cells_pinned (device_param) == true) ? "yes" : "no", (double) device_param->pipe_cands / (total / 1000.0), (double) hc_peak_rss () / (1024 * 1024));

  // The stages above partition the total. The five below are measured inside copy, so they are a
  // different quantity and get a line of their own rather than a further 220 characters on that one.

  fprintf (stderr, "[host] device #%u", device_param->device_id + 1);

  for (int i = PIPE_TOTAL_END; i < PIPE_SLOTS; i++)
  {
    fprintf (stderr, ", %s %.0f (%.1f%% of copy, %.2f ms)", names[i], device_param->pipe_msec[i], (copy_ms > 0.0) ? 100.0 * device_param->pipe_msec[i] / copy_ms : 0.0, device_param->pipe_msec[i] / (double) device_param->pipe_launches);
  }

  fprintf (stderr, "\n");
}

// A fast hash mode has two kernel shapes, and every site that binds, autotunes, self tests or runs one
// of them has to pick a side. The optimized shape is entered per password length: kernel1 is
// m00000_s04 up to 16 bytes, kernel2 is _s08 up to 32, kernel3 is _s16 from there up. The pure shape
// is kernel4 alone, m00000_sxx.
//
// OPTI_TYPE_OPTIMIZED_KERNEL on its own does not say which shape is in play: interface.c sets it for a
// hash mode that has no pure kernel whatever the user asked for, and the device engine binds kernel4
// even then, because it reads the candidate as an array. So the attack kern has to be asked as well.

bool is_opti_kernel_no_pcfg (const hashcat_ctx_t *hashcat_ctx)
{
  if ((hashcat_ctx->hashconfig->opti_type & OPTI_TYPE_OPTIMIZED_KERNEL) == 0) return false;

  if (hashcat_ctx->user_options_extra->attack_kern == ATTACK_KERN_PCFG) return false;

  return true;
}

// A slow hash builds a chunk's candidates in the amp kernel, once for all the salts the chunk is tested
// against. Four modes then convert them to UTF-16 in place. A fast hash builds its candidates inside
// its own kernel and has nothing to prepare here.

static int prepare_candidates (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u64 pws_cnt)
{
  const hashconfig_t   *hashconfig   = hashcat_ctx->hashconfig;
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (hashconfig->attack_exec == ATTACK_EXEC_INSIDE_KERNEL) return 0;

  if (user_options->slow_candidates == false)
  {
    const u64 amp_base_cnt = (device_param->amp_base_cnt > 0) ? device_param->amp_base_cnt : pws_cnt;

    // A single-item mask amplifier updates the coalesced base copy in place, because building those
    // candidates in the kernel copies a whole pw_t per work item, which a slow hash with few
    // iterations pays for in full.

    if ((user_options->attack_mode == ATTACK_MODE_BF) && (amp_base_cnt == pws_cnt))
    {
      if (hc_dev_memcpy_d2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_PWS_BUF], 0, device_param->d_buf[HC_DEV_BUF_PWS_AMP_BUF], 0, pws_cnt * sizeof (pw_t)) == -1) return -1;
    }

    if (run_kernel_amp (hashcat_ctx, device_param, amp_base_cnt, pws_cnt) == -1) return -1;
  }

  if (hashconfig->opts_type & OPTS_TYPE_POST_AMP_UTF16LE)
  {
    if (run_kernel_utf8toutf16le (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_PWS_BUF], pws_cnt) == -1) return -1;
  }

  return 0;
}

static int choose_kernel (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u32 highest_pw_len, const u64 pws_pos, const u64 pws_cnt, const u32 chunk_kind, const u32 salt_pos, const bool is_autotune)
{
  bridge_ctx_t   *bridge_ctx   = hashcat_ctx->bridge_ctx;
  hashconfig_t   *hashconfig   = hashcat_ctx->hashconfig;
  hashes_t       *hashes       = hashcat_ctx->hashes;
  module_ctx_t   *module_ctx   = hashcat_ctx->module_ctx;
  status_ctx_t   *status_ctx   = hashcat_ctx->status_ctx;
  user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->stdout_flag == true)
  {
    return process_stdout (hashcat_ctx, device_param, pws_cnt);
  }

  if (hashconfig->attack_exec == ATTACK_EXEC_INSIDE_KERNEL)
  {
    hc_timer_t timer_fast;

    pipe_mark (&timer_fast);

    // hcwl fusion: the batch is an .hcwl container and this device built a fused kernel for this mode
    // (recipe m04000_fcwl in the pure program, or NTLM m01000_fcwl in the optimized one). Decode and hash
    // inline instead of hashing a staged pw_t buffer. This supersedes both the optimized and the pure
    // kernel selection below; the salt loop in run_cracker_loop () has already set this salt's digests in
    // kernel_param, and run_copy () uploaded the container and skipped the pw_t decode.

    if ((device_param->hcwl_active == true) && (device_param->hcwl_fused == true))
    {
      if (run_fcwl_fused (hashcat_ctx, device_param, pws_pos) == -1) return -1;
    }
    else if (is_opti_kernel_no_pcfg (hashcat_ctx) == true)
    {
      // this is not perfectly right, only in case algorithm has to add 0x80 (most of the cases for fast optimized kernels)

      if (highest_pw_len < 16)
      {
        if (run_kernel (hashcat_ctx, device_param, KERN_RUN_1, pws_pos, pws_cnt, true, chunk_kind, is_autotune) == -1) return -1;
      }
      else if (highest_pw_len < 32)
      {
        if (run_kernel (hashcat_ctx, device_param, KERN_RUN_2, pws_pos, pws_cnt, true, chunk_kind, is_autotune) == -1) return -1;
      }
      else
      {
        if (run_kernel (hashcat_ctx, device_param, KERN_RUN_3, pws_pos, pws_cnt, true, chunk_kind, is_autotune) == -1) return -1;
      }
    }
    else
    {
      if (run_kernel (hashcat_ctx, device_param, KERN_RUN_4, pws_pos, pws_cnt, true, chunk_kind, is_autotune) == -1) return -1;
    }

    pipe_acc (device_param, PIPE_LAUNCH, &timer_fast);

    pipe_launch_done (device_param, pws_cnt);
  }
  else
  {
    // innerloop prediction to get a speed estimation is hard, because we don't know in advance how much
    // time the different kernels take and if their weightnings are equally distributed.
    // - for instance, a regular _loop kernel is likely to be the slowest, but _loop2 kernel can also be slow.
    //   in fact, _loop2 can be even slower (see iTunes backup >= 10.0).
    // - hooks can have a large influence depending on the OS.
    //   spawning threads and memory allocations take a lot of time on windows (compared to linux).
    // - the kernel execution can take shortcuts based on intermediate values
    //   while these intermediate values depend on input values.
    // - if we measure runtimes of different kernels to find out about their weightning
    //   we need to call them with real input values otherwise we miss the shortcuts inside the kernel.
    // - the problem is that these real input values could crack the hash which makes the chaos perfect.
    //
    // so the innerloop prediction is not perfectly accurate, because we:
    //
    // 1. completely ignore hooks and the time they take.
    // 2. assume that the code in _loop and _loop2 is similar,
    //    but we respect the different iteration counts in _loop and _loop2.
    // 3. ignore _comp kernel runtimes (probably irrelevant).
    //
    // as soon as the first restore checkpoint is reached the prediction is accurate.
    // also the closer it gets to that point.

    /* workflow overview:

      ATTACK_EXEC_OUTSIDE_KERNEL:
        (the amplifier and the UTF-16 conversion run once per chunk, in run_cracker_loop ())
        RUN_INIT
        COPY_HOOK_DATA_TO_HOST
        CALL_HOOK12
        COPY_HOOK_DATA_TO_DEVICE
        SALT_REPEATS (default 1):
          RUN_PREPARE
          ITER_REPEATS:
            RUN_LOOP
            RUN_EXTENTED
          COPY_BRIDGE_MATERIAL_TO_HOST
          BRIDGE_LOOP
          COPY_BRIDGE_MATERIAL_TO_DEVICE
          COPY_HOOK_DATA_TO_HOST
          CALL_HOOK23
          COPY_HOOK_DATA_TO_DEVICE
        RUN_INIT2
        SALT_REPEATS (default 1):
          RUN_PREPARE2
          ITER2_REPEATS:
            RUN_LOOP2
          COPY_BRIDGE_MATERIAL_TO_HOST
          BRIDGE_LOOP2
          COPY_BRIDGE_MATERIAL_TO_DEVICE
        DEEP_COMP_KERNEL:
          RUN_AUX1/2/3/4/5
        RUN_COMP
        CLEAN_HOOK_DATA
    */

    hc_timer_t timer_stage;

    pipe_mark (&timer_stage);

    if (true)
    {
      if (hashconfig->kern_bits & KERN_BIT_INIT)
      {
        if (run_kernel (hashcat_ctx, device_param, KERN_RUN_1, pws_pos, pws_cnt, false, 0, is_autotune) == -1) return -1;
      }

      if (hashconfig->kern_bits & KERN_BIT_HOOK12)
      {
        if (run_kernel (hashcat_ctx, device_param, KERN_RUN_12, pws_pos, pws_cnt, false, 0, is_autotune) == -1) return -1;

        if (hc_dev_memcpy_d2h (hashcat_ctx, device_param, device_param->hooks_buf, device_param->d_buf[HC_DEV_BUF_HOOKS], 0, pws_cnt * hashconfig->hook_size) == -1) return -1;

        if (hc_dev_synchronize (hashcat_ctx, device_param) == -1) return -1;

        const int hook_threads = (int) user_options->hook_threads;

        hook_thread_param_t *hook_threads_param = (hook_thread_param_t *) hcmalloc (hook_threads * sizeof (hook_thread_param_t));
        hc_thread_t         *c_threads          = (hc_thread_t *)         hcmalloc (hook_threads * sizeof (hc_thread_t));

        int hook_threads_live = 0;

        for (int i = 0; i < hook_threads; i++)
        {
          hook_thread_param_t *hook_thread_param = hook_threads_param + i;

          hook_thread_param->tid = i;
          hook_thread_param->tsz = hook_threads;

          hook_thread_param->module_ctx = module_ctx;
          hook_thread_param->status_ctx = status_ctx;

          hook_thread_param->device_param = device_param;

          hook_thread_param->hook_extra_param = module_ctx->hook_extra_params[i];
          hook_thread_param->hook_salts_buf = hashes->hook_salts_buf;

          hook_thread_param->salt_pos = salt_pos;

          hook_thread_param->salt_per_pw = (user_options->attack_mode == ATTACK_MODE_ASSOCIATION);
          hook_thread_param->pws_pos     = device_param->kernel_param.pws_pos;

          hook_thread_param->pws_cnt = pws_cnt;

          // this runs on every kernel launch for a mode with a hook, so a failed create must not
          // leave an unset handle for hc_thread_wait () to join. Run the hook here and keep the
          // handles that started packed at the front.

          if (hc_thread_create_ok (c_threads[hook_threads_live], hook12_thread, hook_thread_param) == true)
          {
            hook_threads_live++;
          }
          else
          {
            hook12_thread (hook_thread_param);
          }
        }

        hc_thread_wait (hook_threads_live, c_threads);

        hcfree (c_threads);
        hcfree (hook_threads_param);

        if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_HOOKS], 0, device_param->hooks_buf, pws_cnt * hashconfig->hook_size) == -1) return -1;
      }
    }

    pipe_acc (device_param, PIPE_INIT, &timer_stage);

    if (true)
    {
      const u32 salt_repeats = hashes->salts_buf[salt_pos].salt_repeats;

      for (u32 salt_repeat = 0; salt_repeat <= salt_repeats; salt_repeat++)
      {
        device_param->kernel_param.salt_repeat = salt_repeat;

        if (hashconfig->kern_bits & KERN_BIT_LOOP_PREPARE)
        {
          if (run_kernel (hashcat_ctx, device_param, KERN_RUN_2P, pws_pos, pws_cnt, false, 0, is_autotune) == -1) return -1;
        }

        if (true)
        {
          const u32 iter = hashes->salts_buf[salt_pos].salt_iter;

          u32 loop_step = device_param->kernel_loops;

          // a bridge that does not declare BRIDGE_TYPE_LOOP_CHUNKED ignores the chunk bounds and
          // computes the whole range on every call, so handing it a subdivided range would repeat
          // the same work. give it the iteration space in one piece instead.

          if (hashconfig->bridge_type & BRIDGE_TYPE_LAUNCH_LOOP)
          {
            if ((hashconfig->bridge_type & BRIDGE_TYPE_LOOP_CHUNKED) == 0) loop_step = iter;
          }

          for (u32 loop_pos = 0, slow_iteration = 0; loop_pos < iter; loop_pos += loop_step, slow_iteration++)
          {
            u32 loop_left = iter - loop_pos;

            loop_left = MIN (loop_left, loop_step);

            device_param->kernel_param.loop_pos = loop_pos;
            device_param->kernel_param.loop_cnt = loop_left;

            if (hashconfig->kern_bits & KERN_BIT_LOOP)
            {
              if (run_kernel (hashcat_ctx, device_param, KERN_RUN_2, pws_pos, pws_cnt, true, slow_iteration, is_autotune) == -1) return -1;
            }

            if (hashconfig->kern_bits & KERN_BIT_LOOP_EXTENDED)
            {
              if (run_kernel (hashcat_ctx, device_param, KERN_RUN_2E, pws_pos, pws_cnt, true, slow_iteration, is_autotune) == -1) return -1;
            }

            // The loop kernels are the launch on this path, and a mode whose loop is all of its work
            // was reading zero here with PIPE_OTHER holding the whole run.

            pipe_acc (device_param, PIPE_LAUNCH, &timer_stage);

            if (hashconfig->bridge_type & BRIDGE_TYPE_LAUNCH_LOOP)
            {
              // only let the bridge write the exec_msec ring when it replaced the loop kernel.
              // otherwise that kernel still runs above and already owns the ring, and mixing
              // two different timed units into one average would make it meaningless.

              const u32 event_update = (hashconfig->bridge_type & BRIDGE_TYPE_REPLACE_LOOP) ? true : false;

              if (run_bridge_loop (hashcat_ctx, device_param, salt_pos, pws_cnt, loop_pos, loop_left, event_update) == -1) return -1;

              // run_bridge_loop () books its own span against PIPE_XFER and PIPE_LAUNCH, so the mark
              // keeps it out of the accumulator above rather than counting it in both.

              pipe_mark (&timer_stage);
            }

            //bug?
            //while (status_ctx->run_thread_level2 == false) break;
            if (status_ctx->run_thread_level2 == false) break;

            /**
             * speed
             */

            const u32 iter1r = hashes->salts_buf[salt_pos].salt_iter  * (salt_repeats + 1);
            const u32 iter2r = hashes->salts_buf[salt_pos].salt_iter2 * (salt_repeats + 1);
            const u32 iter3r = hashes->salts_buf[salt_pos].salt_iter3 * (salt_repeats + 1);

            const double iter_part = (double) ((iter * salt_repeat) + loop_pos + loop_left) / (double) (iter1r + iter2r + iter3r);

            const u64 perf_sum_all = (u64) (pws_cnt * iter_part);

            double speed_msec = hc_timer_get (device_param->timer_speed);

            const u32 speed_pos = device_param->speed_pos;

            device_param->speed_cnt[speed_pos] = perf_sum_all;

            device_param->speed_msec[speed_pos] = speed_msec;

            if (user_options->speed_only == true)
            {
              if (speed_msec > 4000)
              {
                // the launches booked before this one stay in the window

                device_param->speed_pos = speed_pos + 1;

                device_param->speed_only_finish = true;

                return 0;
              }
            }
          }

          if (hashconfig->kern_bits & KERN_BIT_HOOK23)
          {
            if (run_kernel (hashcat_ctx, device_param, KERN_RUN_23, pws_pos, pws_cnt, false, 0, is_autotune) == -1) return -1;

            if (hc_dev_memcpy_d2h (hashcat_ctx, device_param, device_param->hooks_buf, device_param->d_buf[HC_DEV_BUF_HOOKS], 0, pws_cnt * hashconfig->hook_size) == -1) return -1;

            if (hc_dev_synchronize (hashcat_ctx, device_param) == -1) return -1;

            // a deep-comp mode answers one digest per comp pass, so its host hook runs inside
            // that loop (below), once per digest, instead of once here

            const bool hook_per_digest = (hashconfig->opts_type & OPTS_TYPE_DEEP_COMP_KERNEL)
                                      && (user_options->attack_mode != ATTACK_MODE_ASSOCIATION);

            if (hook_per_digest == false)
            {
              if (run_hook23_host (hashcat_ctx, device_param, salt_pos, pws_cnt) == -1) return -1;

              if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_HOOKS], 0, device_param->hooks_buf, pws_cnt * hashconfig->hook_size) == -1) return -1;
            }
          }
        }
      }
    }

    // note: they also do not influence the performance screen
    // in case you want to use this, this cane make sense only if your input data comes out of tmps[]

    if (hashconfig->kern_bits & KERN_BIT_INIT2)
    {
      if (run_kernel (hashcat_ctx, device_param, KERN_RUN_INIT2, pws_pos, pws_cnt, false, 0, is_autotune) == -1) return -1;
    }

    if (true)
    {
      const u32 salt_repeats = hashes->salts_buf[salt_pos].salt_repeats;

      for (u32 salt_repeat = 0; salt_repeat <= salt_repeats; salt_repeat++)
      {
        device_param->kernel_param.salt_repeat = salt_repeat;

        if (hashconfig->kern_bits & KERN_BIT_LOOP2_PREPARE)
        {
          if (run_kernel (hashcat_ctx, device_param, KERN_RUN_LOOP2P, pws_pos, pws_cnt, false, 0, is_autotune) == -1) return -1;
        }

        if (hashconfig->kern_bits & KERN_BIT_LOOP2)
        {
          u32 iter = hashes->salts_buf[salt_pos].salt_iter2;

          u32 loop_step = device_param->kernel_loops;

          for (u32 loop_pos = 0, slow_iteration = 0; loop_pos < iter; loop_pos += loop_step, slow_iteration++)
          {
            u32 loop_left = iter - loop_pos;

            loop_left = MIN (loop_left, loop_step);

            device_param->kernel_param.loop_pos = loop_pos;
            device_param->kernel_param.loop_cnt = loop_left;

            if (run_kernel (hashcat_ctx, device_param, KERN_RUN_LOOP2, pws_pos, pws_cnt, true, slow_iteration, is_autotune) == -1) return -1;

            //bug?
            //while (status_ctx->run_thread_level2 == false) break;
            if (status_ctx->run_thread_level2 == false) break;

            /**
             * speed
             */

            const u32 iter1r = hashes->salts_buf[salt_pos].salt_iter  * (salt_repeats + 1);
            const u32 iter2r = hashes->salts_buf[salt_pos].salt_iter2 * (salt_repeats + 1);
            const u32 iter3r = hashes->salts_buf[salt_pos].salt_iter3 * (salt_repeats + 1);

            const double iter_part = (double) (iter1r + (iter * salt_repeat) + loop_pos + loop_left) / (double) (iter1r + iter2r + iter3r);

            const u64 perf_sum_all = (u64) (pws_cnt * iter_part);

            double speed_msec = hc_timer_get (device_param->timer_speed);

            const u32 speed_pos = device_param->speed_pos;

            device_param->speed_cnt[speed_pos] = perf_sum_all;

            device_param->speed_msec[speed_pos] = speed_msec;
          }

          if (hashconfig->bridge_type & BRIDGE_TYPE_LAUNCH_LOOP2)
          {
            if (hc_dev_memcpy_d2h (hashcat_ctx, device_param, device_param->h_tmps, device_param->d_buf[HC_DEV_BUF_TMPS], 0, pws_cnt * hashconfig->tmp_size) == -1) return -1;

            if (hc_dev_synchronize (hashcat_ctx, device_param) == -1) return -1;

            if (bridge_ctx->launch_loop2 (hashcat_ctx, bridge_ctx->platform_context, device_param, hashconfig, hashes, salt_pos, pws_cnt) == false)
            {
              bridges_failed (hashcat_ctx);

              return -1;
            }

            if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_TMPS], 0, device_param->h_tmps, pws_cnt * hashconfig->tmp_size) == -1) return -1;

            if (hc_dev_synchronize (hashcat_ctx, device_param) == -1) return -1;
          }
        }
      }
    }

    if (hashconfig->kern_bits & KERN_BIT_INIT3)
    {
      if (run_kernel (hashcat_ctx, device_param, KERN_RUN_INIT3, pws_pos, pws_cnt, false, 0, is_autotune) == -1) return -1;
    }

    if (true)
    {
      const u32 salt_repeats = hashes->salts_buf[salt_pos].salt_repeats;

      for (u32 salt_repeat = 0; salt_repeat <= salt_repeats; salt_repeat++)
      {
        device_param->kernel_param.salt_repeat = salt_repeat;

        if (hashconfig->kern_bits & KERN_BIT_LOOP3_PREPARE)
        {
          if (run_kernel (hashcat_ctx, device_param, KERN_RUN_LOOP3P, pws_pos, pws_cnt, false, 0, is_autotune) == -1) return -1;
        }

        if (hashconfig->kern_bits & KERN_BIT_LOOP3)
        {
          u32 iter = hashes->salts_buf[salt_pos].salt_iter3;

          u32 loop_step = device_param->kernel_loops;

          for (u32 loop_pos = 0, slow_iteration = 0; loop_pos < iter; loop_pos += loop_step, slow_iteration++)
          {
            u32 loop_left = iter - loop_pos;

            loop_left = MIN (loop_left, loop_step);

            device_param->kernel_param.loop_pos = loop_pos;
            device_param->kernel_param.loop_cnt = loop_left;

            if (run_kernel (hashcat_ctx, device_param, KERN_RUN_LOOP3, pws_pos, pws_cnt, true, slow_iteration, is_autotune) == -1) return -1;

            //bug?
            //while (status_ctx->run_thread_level2 == false) break;
            if (status_ctx->run_thread_level2 == false) break;

            /**
             * speed
             */

            const u32 iter1r = hashes->salts_buf[salt_pos].salt_iter  * (salt_repeats + 1);
            const u32 iter2r = hashes->salts_buf[salt_pos].salt_iter2 * (salt_repeats + 1);
            const u32 iter3r = hashes->salts_buf[salt_pos].salt_iter3 * (salt_repeats + 1);

            const double iter_part = (double) (iter1r + iter2r + (iter * salt_repeat) + loop_pos + loop_left) / (double) (iter1r + iter2r + iter3r);

            const u64 perf_sum_all = (u64) (pws_cnt * iter_part);

            double speed_msec = hc_timer_get (device_param->timer_speed);

            const u32 speed_pos = device_param->speed_pos;

            device_param->speed_cnt[speed_pos] = perf_sum_all;

            device_param->speed_msec[speed_pos] = speed_msec;
          }
        }
      }
    }

    pipe_mark (&timer_stage);

    if (true)
    {
      if (hashconfig->opts_type & OPTS_TYPE_DEEP_COMP_KERNEL)
      {
        // module_ctx->module_deep_comp_kernel () would apply only on the first salt so we can't use it in -a 9 mode
        // Instead we have to call all the registered AUX kernels

        if (user_options->attack_mode == ATTACK_MODE_ASSOCIATION)
        {
          const u32 loops_cnt = hashes->salts_buf[salt_pos].digests_cnt;

          for (u32 loops_pos = 0; loops_pos < loops_cnt; loops_pos++)
          {
            device_param->kernel_param.loop_pos = loops_pos;
            device_param->kernel_param.loop_cnt = loops_cnt;

            int aux_cnt = 0;

            bool aux_stopped = false;

            for (u32 aux_idx = 0; aux_idx < AUX_KERNEL_CNT; aux_idx++)
            {
              if ((hashconfig->kern_bits & (KERN_BIT_AUX1 << aux_idx)) == 0) continue;

              if (run_kernel (hashcat_ctx, device_param, aux_kern_run[aux_idx], pws_pos, pws_cnt, false, 0, is_autotune) == -1) return -1;

              if (status_ctx->run_thread_level2 == false)
              {
                aux_stopped = true;

                break;
              }

              aux_cnt++;
            }

            if (aux_stopped == true) break;

            if (aux_cnt == 0)
            {
              if (hashconfig->kern_bits & KERN_BIT_COMP)
              {
                if (run_kernel (hashcat_ctx, device_param, KERN_RUN_3, pws_pos, pws_cnt, false, 0, is_autotune) == -1) return -1;
              }

              if (status_ctx->run_thread_level2 == false) break;
            }
          }
        }
        else
        {
          const u32 loops_cnt = hashes->salts_buf[salt_pos].digests_cnt;

          for (u32 loops_pos = 0; loops_pos < loops_cnt; loops_pos++)
          {
            device_param->kernel_param.loop_pos = loops_pos;
            device_param->kernel_param.loop_cnt = loops_cnt;

            // a hook that answers one digest per comp pass runs on the host once per digest,
            // so each pass only carries the verdict for its own digest

            if (hashconfig->kern_bits & KERN_BIT_HOOK23)
            {
              const int rc_hook = run_hook23_host (hashcat_ctx, device_param, salt_pos, pws_cnt);

              if (rc_hook == -1) return -1;

              // the host buffer still holds the verdicts of the previous digest, so a pass the hook
              // did not finish must not reach the comp kernel

              if (rc_hook == 1) break;

              if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_HOOKS], 0, device_param->hooks_buf, pws_cnt * hashconfig->hook_size) == -1) return -1;
            }

            const u32 deep_comp_kernel = module_ctx->module_deep_comp_kernel (hashes, salt_pos, loops_pos);

            if (run_kernel (hashcat_ctx, device_param, deep_comp_kernel, pws_pos, pws_cnt, false, 0, is_autotune) == -1) return -1;

            if (status_ctx->run_thread_level2 == false) break;
          }
        }
      }
      else
      {
        if (hashconfig->kern_bits & KERN_BIT_COMP)
        {
          if (run_kernel (hashcat_ctx, device_param, KERN_RUN_3, pws_pos, pws_cnt, false, 0, is_autotune) == -1) return -1;
        }
      }
    }

    pipe_acc (device_param, PIPE_COMP, &timer_stage);

    pipe_launch_done (device_param, pws_cnt);

    /*
     * maybe we should add this zero of temporary buffers
     * however it drops the performance from 7055338 to 7010621

    if (device_param->is_cuda == true)
    {
      if (run_kernel_bzero (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_TMPS], device_param->size_tmps) == -1) return -1;
    }

    if (device_param->is_hip == true)
    {
      if (run_kernel_bzero (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_TMPS], device_param->size_tmps) == -1) return -1;
    }

    if (device_param->is_opencl == true)
    {
      if (run_kernel_bzero (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_TMPS], device_param->size_tmps) == -1) return -1;
    }
    */

    if ((hashconfig->kern_bits & KERN_BIT_HOOK12) || (hashconfig->kern_bits & KERN_BIT_HOOK23))
    {
      if (run_kernel_bzero (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_HOOKS], pws_cnt * hashconfig->hook_size) == -1) return -1;
    }
  }

  return 0;
}

static void rebuild_pws_compressed_append (hc_device_param_t *device_param, const u64 pws_cnt, const u8 chr)
{
  // this function is used if we have to modify the compressed pws buffer in order to
  // append some data to each password candidate

  u32      *tmp_pws_comp = (u32 *)      hcmalloc (device_param->size_pws_comp);
  pw_idx_t *tmp_pws_idx  = (pw_idx_t *) hcmalloc (device_param->size_pws_idx);

  for (u32 i = 0; i < pws_cnt; i++)
  {
    pw_idx_t *pw_idx_src = device_param->pws_idx + i;
    pw_idx_t *pw_idx_dst = tmp_pws_idx + i;

    const u32 src_off = pw_idx_src->off;
    const u32 src_len = pw_idx_src->len;

    u8 buf[256];

    memcpy (buf, device_param->pws_comp + src_off, src_len);

    buf[src_len] = chr;

    const u32 dst_len = src_len + 1;

    const u32 dst_pw_len4 = (dst_len + 3) & ~3; // round up to multiple of 4

    const u32 dst_pw_len4_cnt = dst_pw_len4 / 4;

    pw_idx_dst->cnt = dst_pw_len4_cnt;
    pw_idx_dst->len = src_len; // this is intentionally! src_len can not be dst_len, we dont want the kernel to think 0x80 is part of the password

    u8 *dst = (u8 *) (tmp_pws_comp + pw_idx_dst->off);

    memcpy (dst, buf, dst_len);

    memset (dst + dst_len, 0, dst_pw_len4 - dst_len);

    // prepare next element

    pw_idx_t *pw_idx_dst_next = pw_idx_dst + 1;

    pw_idx_dst_next->off = pw_idx_dst->off + pw_idx_dst->cnt;
  }

  // The buffers belong to the pipeline slot this batch came out of, not to the device, so the slot
  // has to learn about the replacement too. Leaving it pointing at freed memory would only show up
  // one batch later, when the producer refills that slot.

  for (int slot_pos = 0; slot_pos < PW_PIPE_SLOTS; slot_pos++)
  {
    pw_batch_t *slot = &device_param->pws_slot[slot_pos];

    if (slot->pws_comp != device_param->pws_comp) continue;

    slot->pws_comp = tmp_pws_comp;
    slot->pws_idx  = tmp_pws_idx;

    break;
  }

  hcfree (device_param->pws_comp);
  hcfree (device_param->pws_idx);

  device_param->pws_comp = tmp_pws_comp;
  device_param->pws_idx  = tmp_pws_idx;
}

static int run_cuda_kernel_atinit (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, CUdeviceptr buf, const u64 num)
{
  u64 num_elements = num;

  device_param->kernel_params_atinit[0]       = (void *) &buf;
  device_param->kernel_params_atinit_buf64[1] = num_elements;

  const u64 kernel_threads = device_param->kernel_wgs[HC_DEV_KERN_ATINIT];

  num_elements = CEILDIV (num_elements, kernel_threads);

  CUfunction function = device_param->cuda_function[HC_DEV_KERN_ATINIT];

  if (hc_cuLaunchKernel (hashcat_ctx, function, num_elements, 1, 1, kernel_threads, 1, 1, 0, device_param->cuda_stream, device_param->kernel_params_atinit, NULL) == -1) return -1;

  return 0;
}

static int run_cuda_kernel_utf8toutf16le (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, CUdeviceptr buf, const u64 num)
{
  u64 num_elements = num;

  device_param->kernel_params_utf8toutf16le[0]       = (void *) &buf;
  device_param->kernel_params_utf8toutf16le_buf64[1] = num_elements;

  const u64 kernel_threads = device_param->kernel_wgs[HC_DEV_KERN_UTF8TOUTF16LE];

  num_elements = CEILDIV (num_elements, kernel_threads);

  CUfunction function = device_param->cuda_function[HC_DEV_KERN_UTF8TOUTF16LE];

  if (hc_cuLaunchKernel (hashcat_ctx, function, num_elements, 1, 1, kernel_threads, 1, 1, 0, device_param->cuda_stream, device_param->kernel_params_utf8toutf16le, NULL) == -1) return -1;

  return 0;
}

static int run_cuda_kernel_memset32 (hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED hc_device_param_t *device_param, CUdeviceptr buf, const u64 offset, const u32 value, const u64 size)
{
  /* check that the size is multiple of element size */
  if (size % 4 != 0)
  {
    return CUDA_ERROR_INVALID_VALUE;
  }

  return hc_cuMemsetD32 (hashcat_ctx, buf + offset, value, size / 4);
}

static int run_cuda_kernel_bzero (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, CUdeviceptr buf, const u64 size)
{
  const u64 num16d = size / 16;
  const u64 num16m = size % 16;

  if (num16d)
  {
    device_param->kernel_params_bzero[0]       = (void *) &buf;
    device_param->kernel_params_bzero_buf64[1] = num16d;

    const u64 kernel_threads = device_param->kernel_wgs[HC_DEV_KERN_BZERO];

    u64 num_elements = CEILDIV (num16d, kernel_threads);

    CUfunction function = device_param->cuda_function[HC_DEV_KERN_BZERO];

    if (hc_cuLaunchKernel (hashcat_ctx, function, num_elements, 1, 1, kernel_threads, 1, 1, 0, device_param->cuda_stream, device_param->kernel_params_bzero, NULL) == -1) return -1;
  }

  if (num16m)
  {
    if (hc_cuMemcpyHtoD (hashcat_ctx, buf + (num16d * 16), bzeros, num16m) == -1) return -1;
  }

  return 0;
}

static int run_hip_kernel_atinit (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, hipDeviceptr_t buf, const u64 num)
{
  u64 num_elements = num;

  device_param->kernel_params_atinit[0]       = (void *) &buf;
  device_param->kernel_params_atinit_buf64[1] = num_elements;

  const u64 kernel_threads = device_param->kernel_wgs[HC_DEV_KERN_ATINIT];

  num_elements = CEILDIV (num_elements, kernel_threads);

  hipFunction_t function = device_param->hip_function[HC_DEV_KERN_ATINIT];

  if (hc_hipLaunchKernel (hashcat_ctx, function, num_elements, 1, 1, kernel_threads, 1, 1, 0, device_param->hip_stream, device_param->kernel_params_atinit, NULL) == -1) return -1;

  return 0;
}

static int run_hip_kernel_utf8toutf16le (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, hipDeviceptr_t buf, const u64 num)
{
  u64 num_elements = num;

  device_param->kernel_params_utf8toutf16le[0]       = (void *) &buf;
  device_param->kernel_params_utf8toutf16le_buf64[1] = num_elements;

  const u64 kernel_threads = device_param->kernel_wgs[HC_DEV_KERN_UTF8TOUTF16LE];

  num_elements = CEILDIV (num_elements, kernel_threads);

  hipFunction_t function = device_param->hip_function[HC_DEV_KERN_UTF8TOUTF16LE];

  if (hc_hipLaunchKernel (hashcat_ctx, function, num_elements, 1, 1, kernel_threads, 1, 1, 0, device_param->hip_stream, device_param->kernel_params_utf8toutf16le, NULL) == -1) return -1;

  return 0;
}

static int run_hip_kernel_memset32 (hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED hc_device_param_t *device_param, hipDeviceptr_t buf, const u64 offset, const u32 value, const u64 size)
{
  /* check that the size is multiple of element size */
  if (size % 4 != 0)
  {
    return hipErrorInvalidValue;
  }

  return hc_hipMemsetD32 (hashcat_ctx, buf + offset, value, size / 4);
}

static int run_hip_kernel_bzero (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, hipDeviceptr_t buf, const u64 size)
{
  const u64 num16d = size / 16;
  const u64 num16m = size % 16;

  if (num16d)
  {
    device_param->kernel_params_bzero[0]       = (void *) &buf;
    device_param->kernel_params_bzero_buf64[1] = num16d;

    const u64 kernel_threads = device_param->kernel_wgs[HC_DEV_KERN_BZERO];

    u64 num_elements = CEILDIV (num16d, kernel_threads);

    hipFunction_t function = device_param->hip_function[HC_DEV_KERN_BZERO];

    if (hc_hipLaunchKernel (hashcat_ctx, function, num_elements, 1, 1, kernel_threads, 1, 1, 0, device_param->hip_stream, device_param->kernel_params_bzero, NULL) == -1) return -1;
  }

  if (num16m)
  {
    if (hc_hipMemcpyHtoD (hashcat_ctx, buf + (num16d * 16), bzeros, num16m) == -1) return -1;
  }

  return 0;
}

#if defined (__APPLE__)
static int run_metal_kernel_atinit (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, mtl_mem_t mem, const u64 num)
{
  u64 num_elements = num;

  device_param->kernel_params_atinit_buf64[1] = num_elements;

  const u64 kernel_threads = device_param->kernel_wgs[HC_DEV_KERN_ATINIT];

  num_elements = round_up_multiple_32 (num_elements, kernel_threads);

  const size_t global_work_size[3] = { num_elements,    1, 1 };
  const size_t local_work_size[3]  = { kernel_threads,  1, 1 };

  id metal_command_buffer = NULL;
  id metal_command_encoder = NULL;

  if (hc_mtlEncodeComputeCommand_pre (hashcat_ctx, device_param, device_param->metal_pipeline[HC_DEV_KERN_ATINIT], device_param->metal_command_queue, &metal_command_buffer, &metal_command_encoder) == -1) return -1;

  if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, 0, mem.buf_ptr, NULL, 0) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);
  if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, 1, NULL, device_param->kernel_params_atinit[1], sizeof (u64)) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);

  double ms = 0;

  if (hc_mtlEncodeComputeCommand (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer, 1, global_work_size, local_work_size, &ms) == -1) return -1;

  return 0;
}

static int run_metal_kernel_utf8toutf16le (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, mtl_mem_t mem, const u64 num)
{
  u64 num_elements = num;

  device_param->kernel_params_utf8toutf16le_buf64[1] = num_elements;

  const u64 kernel_threads = device_param->kernel_wgs[HC_DEV_KERN_UTF8TOUTF16LE];

  num_elements = round_up_multiple_32 (num_elements, kernel_threads);

  const size_t global_work_size[3] = { num_elements,    1, 1 };
  const size_t local_work_size[3]  = { kernel_threads,  1, 1 };

  id metal_command_buffer = NULL;
  id metal_command_encoder = NULL;

  if (hc_mtlEncodeComputeCommand_pre (hashcat_ctx, device_param, device_param->metal_pipeline[HC_DEV_KERN_UTF8TOUTF16LE], device_param->metal_command_queue, &metal_command_buffer, &metal_command_encoder) == -1) return -1;

  if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, 0, mem.buf_ptr, NULL, 0) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);
  if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, 1, NULL, device_param->kernel_params_utf8toutf16le[1], sizeof (u64)) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);

  double ms = 0;

  if (hc_mtlEncodeComputeCommand (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer, 1, global_work_size, local_work_size, &ms) == -1) return -1;

  return 0;
}

static int run_metal_kernel_bzero (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, mtl_mem_t mem, const u64 size)
{
  const u64 num16d = size / 16;
  const u64 num16m = size % 16;

  // with apple GPU clEnqueueWriteBuffer() return CL_INVALID_VALUE, workaround

  if (num16d)
  {
    const u64 kernel_threads = device_param->kernel_wgs[HC_DEV_KERN_BZERO];

    u64 num_elements = round_up_multiple_32 (num16d, kernel_threads);

    id metal_command_buffer = NULL;
    id metal_command_encoder = NULL;

    if (hc_mtlEncodeComputeCommand_pre (hashcat_ctx, device_param, device_param->metal_pipeline[HC_DEV_KERN_BZERO], device_param->metal_command_queue, &metal_command_buffer, &metal_command_encoder) == -1) return -1;

    if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, 0, mem.buf_ptr, NULL, 0) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);
    if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, 1, NULL, (void *) &num16d, sizeof (u64)) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);

    const size_t global_work_size[3] = { num_elements,   1, 1 };
    const size_t local_work_size[3]  = { kernel_threads, 1, 1 };

    double ms = 0;

    if (hc_mtlEncodeComputeCommand (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer, 1, global_work_size, local_work_size, &ms) == -1) return -1;
  }

  if (num16m)
  {
    if (device_param->opencl_platform_vendor_id == VENDOR_ID_APPLE && \
       (device_param->opencl_device_vendor_id == VENDOR_ID_INTEL_SDK || device_param->opencl_device_vendor_id == VENDOR_ID_APPLE) && \
       device_param->opencl_device_type & CL_DEVICE_TYPE_GPU)
    {
      u8 *bzeros_apple = (u8 *) hccalloc (num16m, sizeof (u8));

      if (hc_mtlMemcpyHtoD (hashcat_ctx, device_param, device_param->metal_device, device_param->metal_command_queue, mem, num16d * 16, bzeros_apple, num16m) == -1) return -1;

      hcfree (bzeros_apple);
    }
    else
    {
      if (hc_mtlMemcpyHtoD (hashcat_ctx, device_param, device_param->metal_device, device_param->metal_command_queue, mem, num16d * 16, bzeros, num16m) == -1) return -1;
    }
  }

  return 0;
}

static int run_metal_kernel_memset32 (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, mtl_mem_t mem, const u64 offset, const u32 value, const u64 size)
{
  int rc;

  const u64 N = size / 4;

  /* check that the size is multiple of element size */
  if (size % 4 != 0)
  {
    return CL_INVALID_VALUE;
  }

  u32 *tmp = (u32 *) hcmalloc (size);

  for (u64 i = 0; i < N; i++)
  {
    tmp[i] = value;
  }

  rc = hc_mtlMemcpyHtoD (hashcat_ctx, device_param, device_param->metal_device, device_param->metal_command_queue, mem, offset, tmp, size);

  hcfree (tmp);

  return rc;
}
#endif // __APPLE__

static int run_opencl_kernel_atinit (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, cl_mem buf, const u64 num)
{
  u64 num_elements = num;

  device_param->kernel_params_atinit_buf64[1] = num_elements;

  const u64 kernel_threads = device_param->kernel_wgs[HC_DEV_KERN_ATINIT];

  num_elements = round_up_multiple_64 (num_elements, kernel_threads);

  cl_kernel kernel = device_param->opencl_kernel[HC_DEV_KERN_ATINIT];

  const size_t global_work_size[3] = { num_elements,    1, 1 };
  const size_t local_work_size[3]  = { kernel_threads,  1, 1 };

  if (hc_clSetKernelArg (hashcat_ctx, kernel, 0, sizeof (cl_mem), (void *) &buf) == -1) return -1;

  if (hc_clSetKernelArg (hashcat_ctx, kernel, 1, sizeof (cl_ulong), device_param->kernel_params_atinit[1]) == -1) return -1;

  if (hc_clEnqueueNDRangeKernel (hashcat_ctx, device_param->opencl_command_queue, kernel, 1, NULL, global_work_size, local_work_size, 0, NULL, NULL) == -1) return -1;

  return 0;
}

static int run_opencl_kernel_utf8toutf16le (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, cl_mem buf, const u64 num)
{
  u64 num_elements = num;

  device_param->kernel_params_utf8toutf16le_buf64[1] = num_elements;

  const u64 kernel_threads = device_param->kernel_wgs[HC_DEV_KERN_UTF8TOUTF16LE];

  num_elements = round_up_multiple_64 (num_elements, kernel_threads);

  cl_kernel kernel = device_param->opencl_kernel[HC_DEV_KERN_UTF8TOUTF16LE];

  const size_t global_work_size[3] = { num_elements,    1, 1 };
  const size_t local_work_size[3]  = { kernel_threads,  1, 1 };

  if (hc_clSetKernelArg (hashcat_ctx, kernel, 0, sizeof (cl_mem), (void *) &buf) == -1) return -1;

  if (hc_clSetKernelArg (hashcat_ctx, kernel, 1, sizeof (cl_ulong), device_param->kernel_params_utf8toutf16le[1]) == -1) return -1;

  if (hc_clEnqueueNDRangeKernel (hashcat_ctx, device_param->opencl_command_queue, kernel, 1, NULL, global_work_size, local_work_size, 0, NULL, NULL) == -1) return -1;

  return 0;
}

static int run_opencl_kernel_memset32 (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, cl_mem buf, const u64 offset, const u32 value, const u64 size)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;
  const OCL_PTR       *ocl         = backend_ctx->ocl;

  int rc;

  /* workaround if missing clEnqueueFillBuffer() */
  if (ocl->clEnqueueFillBuffer == NULL)
  {
    const u64 N = size / 4;

    /* check that the size is multiple of element size */
    if (size % 4 != 0)
    {
      return CL_INVALID_VALUE;
    }

    u32 *tmp = (u32 *) hcmalloc (size);

    for (u64 i = 0; i < N; i++)
    {
      tmp[i] = value;
    }

    /* blocking */
    rc = hc_clEnqueueWriteBuffer (hashcat_ctx, device_param->opencl_command_queue, buf, CL_TRUE, offset, size, tmp, 0, NULL, NULL);

    hcfree (tmp);
  }
  else
  {
    rc = hc_clEnqueueFillBuffer (hashcat_ctx, device_param->opencl_command_queue, buf, &value, sizeof (u32), offset, size, 0, NULL, NULL);
  }

  return rc;
}

static int run_opencl_kernel_bzero (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, cl_mem buf, const u64 size)
{
  const u64 num16d = size / 16;
  const u64 num16m = size % 16;

  // with apple GPU clEnqueueWriteBuffer() return CL_INVALID_VALUE, workaround

  if (num16d)
  {
    const u64 kernel_threads = device_param->kernel_wgs[HC_DEV_KERN_BZERO];

    u64 num_elements = round_up_multiple_64 (num16d, kernel_threads);

    cl_kernel kernel = device_param->opencl_kernel[HC_DEV_KERN_BZERO];

    if (hc_clSetKernelArg (hashcat_ctx, kernel, 0, sizeof (cl_mem),   &buf)    == -1) return -1;
    if (hc_clSetKernelArg (hashcat_ctx, kernel, 1, sizeof (cl_ulong), &num16d) == -1) return -1;

    const size_t global_work_size[3] = { num_elements,   1, 1 };
    const size_t local_work_size[3]  = { kernel_threads, 1, 1 };

    if (hc_clEnqueueNDRangeKernel (hashcat_ctx, device_param->opencl_command_queue, kernel, 1, NULL, global_work_size, local_work_size, 0, NULL, NULL) == -1) return -1;
  }

  if (num16m)
  {
    if (device_param->opencl_platform_vendor_id == VENDOR_ID_APPLE && \
       (device_param->opencl_device_vendor_id == VENDOR_ID_INTEL_SDK || device_param->opencl_device_vendor_id == VENDOR_ID_APPLE) && \
       device_param->opencl_device_type & CL_DEVICE_TYPE_GPU)
    {
      u8 *bzeros_apple = (u8 *) hccalloc (num16m, sizeof (u8));

      if (hc_clEnqueueWriteBuffer (hashcat_ctx, device_param->opencl_command_queue, buf, CL_TRUE, num16d * 16, num16m, bzeros_apple, 0, NULL, NULL) == -1) return -1;

      hcfree (bzeros_apple);
    }
    else
    {
      if (hc_clEnqueueWriteBuffer (hashcat_ctx, device_param->opencl_command_queue, buf, CL_TRUE, num16d * 16, num16m, bzeros, 0, NULL, NULL) == -1) return -1;
    }
  }

  return 0;
}

// The utility kernels, with the device rather than the caller deciding which runtime runs them.
// Every one of these takes a buffer by its unified handle, so a caller that holds a slot does not
// have to resolve what a slot is on this device.

int run_kernel_atinit (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, hc_dev_mem_t mem, const u64 num)
{
  if (device_param->is_cuda   == true) return run_cuda_kernel_atinit   (hashcat_ctx, device_param, mem.cuda, num);
  if (device_param->is_hip    == true) return run_hip_kernel_atinit    (hashcat_ctx, device_param, mem.hip,  num);
  #if defined (__APPLE__)
  if (device_param->is_metal  == true) return run_metal_kernel_atinit  (hashcat_ctx, device_param, mem.metal, num);
  #endif
  if (device_param->is_opencl == true) return run_opencl_kernel_atinit (hashcat_ctx, device_param, mem.opencl, num);

  return 0;
}

int run_kernel_utf8toutf16le (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, hc_dev_mem_t mem, const u64 num)
{
  if (device_param->is_cuda   == true) return run_cuda_kernel_utf8toutf16le   (hashcat_ctx, device_param, mem.cuda, num);
  if (device_param->is_hip    == true) return run_hip_kernel_utf8toutf16le    (hashcat_ctx, device_param, mem.hip,  num);
  #if defined (__APPLE__)
  if (device_param->is_metal  == true) return run_metal_kernel_utf8toutf16le  (hashcat_ctx, device_param, mem.metal, num);
  #endif
  if (device_param->is_opencl == true) return run_opencl_kernel_utf8toutf16le (hashcat_ctx, device_param, mem.opencl, num);

  return 0;
}

int run_kernel_bzero (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, hc_dev_mem_t mem, const u64 size)
{
  if (size == 0) return 0;

  if (device_param->is_cuda   == true) return run_cuda_kernel_bzero   (hashcat_ctx, device_param, mem.cuda, size);
  if (device_param->is_hip    == true) return run_hip_kernel_bzero    (hashcat_ctx, device_param, mem.hip,  size);
  #if defined (__APPLE__)
  if (device_param->is_metal  == true) return run_metal_kernel_bzero  (hashcat_ctx, device_param, mem.metal, size);
  #endif
  if (device_param->is_opencl == true) return run_opencl_kernel_bzero (hashcat_ctx, device_param, mem.opencl, size);

  return 0;
}

int run_kernel_memset32 (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, hc_dev_mem_t mem, const u64 offset, const u32 value, const u64 size)
{
  if (size == 0) return 0;

  if (device_param->is_cuda   == true) return run_cuda_kernel_memset32   (hashcat_ctx, device_param, mem.cuda, offset, value, size);
  if (device_param->is_hip    == true) return run_hip_kernel_memset32    (hashcat_ctx, device_param, mem.hip,  offset, value, size);
  #if defined (__APPLE__)
  if (device_param->is_metal  == true) return run_metal_kernel_memset32  (hashcat_ctx, device_param, mem.metal, offset, value, size);
  #endif
  if (device_param->is_opencl == true) return run_opencl_kernel_memset32 (hashcat_ctx, device_param, mem.opencl, offset, value, size);

  return 0;
}

// What share of the SM's on-chip memory is asked for as shared memory, as a percentage, when the
// device engine is the attack. Zero is the smallest shared partition and so the largest L1, a hundred is
// the reverse, and minus one leaves the driver's own choice alone.
//
// Anything below minus one means do not ask at all, which is the default and is what shipped before
// this existed. Asking for the driver's own choice is not the same call as never asking, so both are
// reachable and both were measured.
//
// **Nothing beats leaving it alone on this card, and the setting is here because a wrong split costs
// a factor of two.** The device engine holds its candidate in an array addressed at a runtime byte
// offset, so the array is scratch and every position reads all sixteen of its words back out of it.
// At full occupancy that is a working set of about ninety kilobytes an SM, and an Ada SM has a
// hundred and twenty eight kilobytes to divide between shared memory and L1, so how it is divided
// looked like the whole game.
//
// One RTX 4090, example.dict, 100 million units, geometry pinned, G candidates/s, beside what Nsight
// Compute reports for the split and the L1 hit rate:
//
//   carveout      never      -1       0      25      50
//   rate          31.16   30.68   12.31   30.28   27.38
//   shared KB         -   65.54       8   65.54  102.40
//   L1 hit %          -    79.6       -    79.6    29.2
//
// The driver already picks 64 KB of shared and leaves L1 the rest, which is enough for a 79.6% hit
// rate, and asking for the same thing changes nothing. Asking for less shared buys nothing because
// there is nothing to buy, and asking for far less costs a factor of two, because the kernel's static
// shared then holds three blocks to an SM.
//
// What the sweep does say, and it is the useful half, is what a *smaller* L1 costs: at 102.4 KB of
// shared the hit rate falls to 29%, L2 goes from 41% busy to 90%, and the launch stops being
// arithmetic bound. Ten per cent, from a cache split nobody chose.

#define PCFG_CARVEOUT_NONE  (-2)
#define PCFG_CARVEOUT_UNSET (-3)

static int pcfg_carveout (void)
{
  static int pct = PCFG_CARVEOUT_UNSET;

  if (pct != PCFG_CARVEOUT_UNSET) return pct;

  const char *env = getenv ("PCFG_CARVEOUT");

  pct = (env != NULL) ? atoi (env) : PCFG_CARVEOUT_NONE;

  if (pct < -1)  pct = PCFG_CARVEOUT_NONE;
  if (pct > 100) pct = 100;

  return pct;
}

// laid out by pcfg_plan_lanes (), further down beside the cells it plans

static u64 pcfg_launch_items  (const hc_device_param_t *device_param, const u64 num_base);
static u64 pcfg_launch_stride (const hc_device_param_t *device_param, const u64 num_base);

// The salt_dimy a launch of a DIMY kernel has to serve, taken from the salt the kernel reads. The
// self-test binds a salt buffer of its own, which holds the one self-test salt. Every other launch
// reads the salt in salt_pos_host.
//
// -a 9 reads one salt per work item, see SALT_POS_HOST in inc_types.h, so one launch serves the salts
// from pws_pos on. A salt of parallelism p takes ceil (p / height) rounds of 1 / p of a slice, so the
// launch cannot finish before the salt with the smallest parallelism has run one round, whatever the
// height. The height is the smallest one at which every other salt is done by then as well, because a
// taller one leaves rows without a lane, and on a full device these rows hold it without doing work.

static u32 launch_salt_dimy (const hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u64 pws_pos, const u64 num)
{
  const hashes_t       *hashes       = hashcat_ctx->hashes;
  const user_options_t *user_options = hashcat_ctx->user_options;

  const bool is_selftest = (device_param->kernel_params[17] == hc_dev_kern_arg (device_param, HC_DEV_BUF_ST_SALTS_BUF));

  if (is_selftest == true) return hashes->st_salts_buf[0].salt_dimy;

  if (user_options->attack_mode != ATTACK_MODE_ASSOCIATION) return hashes->salts_buf[device_param->kernel_param.salt_pos_host].salt_dimy;

  u32 salt_dimy_min = hashes->salts_buf[pws_pos].salt_dimy;

  for (u64 salt_pos = pws_pos + 1; salt_pos < pws_pos + num; salt_pos++)
  {
    salt_dimy_min = MIN (salt_dimy_min, hashes->salts_buf[salt_pos].salt_dimy);
  }

  if (salt_dimy_min <= 1) return salt_dimy_min;

  // A salt of parallelism p keeps up with the smallest one in floor (p / salt_dimy_min) rounds.

  u32 salt_dimy = salt_dimy_min;

  for (u64 salt_pos = pws_pos; salt_pos < pws_pos + num; salt_pos++)
  {
    const u32 p = hashes->salts_buf[salt_pos].salt_dimy;

    salt_dimy = MAX (salt_dimy, CEILDIV (p, p / salt_dimy_min));
  }

  return salt_dimy;
}

// The vector width that one work item of kern_run covers, as the launch below applies it.

static u32 launch_vector_width (const hashconfig_t *hashconfig, const hc_device_param_t *device_param, const u32 kern_run)
{
  u64 simd = 0;

  if (kern_run == KERN_RUN_1)     simd = hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_SIMD_INIT;
  if (kern_run == KERN_RUN_2)     simd = hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_SIMD_LOOP;
  if (kern_run == KERN_RUN_3)     simd = hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_SIMD_COMP;
  if (kern_run == KERN_RUN_INIT2) simd = hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_SIMD_INIT2;
  if (kern_run == KERN_RUN_LOOP2) simd = hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_SIMD_LOOP2;

  const u32 vector_width = (simd != 0) ? device_param->vector_width : 1;

  return vector_width;
}

// How many work items a launch of a mode with OPTS_TYPE_THREAD_MULTI_DISABLE gives one candidate. The
// flag gives each a whole work group, and that stays where the module's tuning variant does not say
// otherwise. Where it does, the loop kernels of the phases it names give a candidate loop_lanes work
// items, several candidates to a work group, and every other kernel of the mode one, see
// tune_variant_t. Whole work groups there would launch up to 32 times the groups the work needs, and
// on an RTX 4090 that cost the single-lane scrypt kernel 17 percent of its speed.

static u64 launch_items_per_candidate (const hc_device_param_t *device_param, const u32 kern_run, const u64 kernel_threads)
{
  if (device_param->kernel_loop_lanes == 0) return kernel_threads;

  u32 phase = 0;

  if ((kern_run == KERN_RUN_2P)     || (kern_run == KERN_RUN_2))     phase = 1u << 0;
  if ((kern_run == KERN_RUN_LOOP2P) || (kern_run == KERN_RUN_LOOP2)) phase = 1u << 1;
  if ((kern_run == KERN_RUN_LOOP3P) || (kern_run == KERN_RUN_LOOP3)) phase = 1u << 2;

  const u64 items = ((device_param->kernel_loop_phases & phase) != 0) ? device_param->kernel_loop_lanes : 1;

  return items;
}

// A batch shorter than one full launch, a small wordlist or the end of any wordlist, used to run in
// work groups of the tuned thread count. 1000 candidates at 1024 threads are one work group, so one
// compute unit does all the work while the others idle, and for a slow hash that costs seconds.
// Narrower groups spread the batch over every compute unit. At equal work per launch the thread
// count costs next to nothing, so full launches keep the tuned value.
//
// The group size is rounded up to whole waves, so the batch never makes more groups than there are
// compute units. Rounding down left one unit with a second group, which then took twice as long as
// the others. The native width is the floor, because a narrower group still occupies a whole wave.
// A thread count the module fixed is kept, since an OpenCL kernel built for it launches with nothing
// else, and so is a DIMY launch, whose rows are fitted to the thread count.

static u64 launch_threads_short_batch (const hashconfig_t *hashconfig, const hc_device_param_t *device_param, const u32 kern_run, const u64 num, const u64 kernel_threads)
{
  if (hashconfig->attack_exec != ATTACK_EXEC_OUTSIDE_KERNEL) return kernel_threads;

  if (hashconfig->opts_type & OPTS_TYPE_THREAD_MULTI_DISABLE) return kernel_threads;

  if (hashconfig->opti_type & (OPTI_TYPE_SLOW_HASH_DIMY_INIT | OPTI_TYPE_SLOW_HASH_DIMY_LOOP | OPTI_TYPE_SLOW_HASH_DIMY_COMP)) return kernel_threads;

  if (device_param->kernel_threads_fixed == true) return kernel_threads;

  if (device_param->opencl_device_type & CL_DEVICE_TYPE_CPU) return kernel_threads;

  const u64 native = device_param->device_preferred_wgs_multiple;

  if (native == 0) return kernel_threads;

  if (kernel_threads <= native) return kernel_threads;

  const u64 work_items = CEILDIV (num, launch_vector_width (hashconfig, device_param, kern_run));

  const u64 processors = device_param->device_processors;

  if (CEILDIV (work_items, kernel_threads) >= processors) return kernel_threads;

  const u64 spread = CEILDIV (CEILDIV (work_items, processors), native) * native;

  const u64 threads = MIN (MAX (spread, native), kernel_threads);

  return threads;
}

// A synchronous wait sleeps in the driver, and the thread wakes up well after the launch has ended:
// 0.4 ms on an RTX 4090, plus as long again for the crack count copied back after it. The device sat
// idle for all of it, 0.6 to 0.8 ms between launches. A cracking launch therefore uploads its
// parameters and copies the count back asynchronously through pinned memory, and its wait sleeps
// through the time the same kernel took last time and polls for the rest.
//
// The margin is how early the sleep ends. It has to cover how late this host wakes, which the sleep
// below measures for itself, and the run to run variation of the kernel, which the floor covers.

#define LAUNCH_MARGIN_MIN_US   1000
#define LAUNCH_MARGIN_MAX_US  20000
#define LAUNCH_POLL_MIN_US      400

// Older mingw headers do not carry the flag, and a Windows that does not know it fails the call,
// which falls back to usleep () below.

#if defined (_WIN)
#ifndef CREATE_WAITABLE_TIMER_HIGH_RESOLUTION
#define CREATE_WAITABLE_TIMER_HIGH_RESOLUTION 0x00000002
#endif
#endif

// usleep () returns on the operating system's timer tick, and on Windows that tick is 15.6 ms unless
// a process asks for a shorter one. A sleep of a few milliseconds there therefore returns many
// milliseconds late, and the device waits for the host while it does. A high resolution waitable
// timer sleeps for the time it was given instead. It needs Windows 10 1803, and where it is missing
// the margin above grows to cover whatever the host does.

static void launch_sleep (const double usec)
{
  if (usec <= 0) return;

  #if defined (_WIN)

  HANDLE timer = CreateWaitableTimerExW (NULL, NULL, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);

  if (timer != NULL)
  {
    LARGE_INTEGER due;

    // a negative due time is relative, in units of 100 ns

    due.QuadPart = -((LONGLONG) (usec * 10));

    const BOOL armed = SetWaitableTimer (timer, &due, 0, NULL, NULL, FALSE);

    if (armed != 0) WaitForSingleObject (timer, INFINITE);

    CloseHandle (timer);

    if (armed != 0) return;
  }

  #endif

  usleep ((useconds_t) usec);
}

// CUDA and HIP record an event behind the crack count, OpenCL gets one back from reading it.

static bool launch_done (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, cl_event opencl_event)
{
  bool done = true;

  if (device_param->is_cuda == true)
  {
    CUDA_PTR *cuda = (CUDA_PTR *) hashcat_ctx->backend_ctx->cuda;

    done = (cuda->cuEventQuery (device_param->cuda_event_done) != CUDA_ERROR_NOT_READY);
  }

  if (device_param->is_hip == true)
  {
    HIP_PTR *hip = (HIP_PTR *) hashcat_ctx->backend_ctx->hip;

    done = (hip->hipEventQuery (device_param->hip_event_done) != hipErrorNotReady);
  }

  if (device_param->is_opencl == true)
  {
    cl_int status = CL_COMPLETE;

    if (hc_clGetEventInfo (hashcat_ctx, opencl_event, CL_EVENT_COMMAND_EXECUTION_STATUS, sizeof (status), &status, NULL) == 0) done = (status <= CL_COMPLETE);
  }

  return done;
}

static void launch_wait (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const double expected_us, cl_event opencl_event)
{
  if (expected_us < LAUNCH_POLL_MIN_US) return;

  double margin_us = (device_param->launch_margin_us > 0) ? device_param->launch_margin_us : LAUNCH_MARGIN_MIN_US;

  margin_us = MAX (margin_us, LAUNCH_MARGIN_MIN_US);
  margin_us = MIN (margin_us, LAUNCH_MARGIN_MAX_US);

  // The margin is how late this host wakes. A launch that is not longer than that cannot be slept
  // through at all, because the sleep would end after the launch whatever it is given, so poll it
  // instead. The margin is left alone here: the longer launches keep it current.

  if (expected_us < (margin_us * 2))
  {
    while (launch_done (hashcat_ctx, device_param, opencl_event) == false) continue;

    return;
  }

  // last, because a launch shorter than the floor would otherwise be given a margin longer than
  // itself, and the sleep below would be handed a negative time

  margin_us = MIN (margin_us, expected_us / 4);

  const double sleep_us = expected_us - margin_us;

  hc_timer_t sleep_timer;

  hc_timer_set (&sleep_timer);

  launch_sleep (sleep_us);

  const double late_us = (hc_timer_get (sleep_timer) * 1000) - sleep_us;

  while (launch_done (hashcat_ctx, device_param, opencl_event) == false) continue;

  // The sleep just told us how late this host wakes, so the next one can end that much earlier. A
  // single late wake up is enough to raise the margin, and one that was an outlier decays again over
  // the launches after it.

  margin_us = MAX (late_us + LAUNCH_MARGIN_MIN_US, margin_us * 0.75);

  margin_us = MIN (margin_us, LAUNCH_MARGIN_MAX_US);

  device_param->launch_margin_us = margin_us;
}

// Where a kernel's time sits in launch_salt_t. A slow hash keeps its init, loop and comp kernel there.
// A fast hash runs one kernel per launch, picked by the password length, and its pure kernel takes the
// first place. The loop extended kernel keeps none. VeraCrypt runs its header check only in the launch
// that crosses a PIM boundary, so that time is not the salt's.

static u32 launch_salt_idx (const u32 slot)
{
  if (slot == HC_DEV_KERN_1) return 0;
  if (slot == HC_DEV_KERN_2) return 1;
  if (slot == HC_DEV_KERN_3) return 2;
  if (slot == HC_DEV_KERN_4) return 0;

  return LAUNCH_SALT_KERNS;
}

// Every salt reaches a loop position in turn, so a position holds the previous salt's launch. Salts can
// differ in cost at the same loop count, Argon2 hashes in their memory size or zip entries in their
// length. A fast kernel's cost can depend on the hash as well: the challenge of 5600 decides how many
// MD5 blocks a candidate takes. A launch is therefore predicted from its salt where it can be.
//
// A launch that follows a launch of the same kernel for the same salt in the same chunk takes that
// launch: the later loop launches, and the comp launch of each further digest. The first launch of a
// kernel for a salt in a chunk takes the salt's own record from an earlier chunk.
//
// The last chunk of a batch is shorter than the others where the amplifier does not divide evenly, and
// a rejected amplifier line shortens a chunk too. A salt therefore keeps one record for a chunk of the
// full step and one for a shorter chunk, so that a short chunk never stands in for a full one.
//
// The candidates of a chunk can make every salt cheaper alike, as a shorter password does for RAR3.
// The record is then scaled by how much the chunk changed the salt before it. The first salt of a
// chunk has no such salt and takes its record as it is.
//
// The position is the fallback while a salt has no record of this launch size.

static void launch_salt_expected (const hc_device_param_t *device_param, const u32 slot, double *recorded_us, u32 *recorded_loops)
{
  if (device_param->launch_salt == NULL) return;

  const u32 idx = launch_salt_idx (slot);

  if (idx == LAUNCH_SALT_KERNS) return;

  const u32 salt_pos = device_param->kernel_param.salt_pos_host;

  if ((device_param->launch_last_salt[idx] == salt_pos) && (device_param->launch_last_chunk[idx] == device_param->launch_chunk))
  {
    recorded_us[0]    = device_param->launch_last_us[idx];
    recorded_loops[0] = device_param->launch_last_loops[idx];

    return;
  }

  const u32 kind = device_param->launch_chunk_kind;

  if (device_param->launch_salt_num[kind] != device_param->kernel_param.gid_max) return;
  if (device_param->launch_salt_il[kind]  != device_param->kernel_param.il_cnt)  return;

  const launch_salt_t *own = &device_param->launch_salt[(kind * device_param->launch_salt_cnt) + salt_pos];

  if (own->us[idx] == 0) return;

  const double factor = (device_param->launch_factor_chunk[idx] == device_param->launch_chunk) ? device_param->launch_factor[idx] : 1;

  recorded_us[0]    = own->us[idx] * factor;
  recorded_loops[0] = (slot == HC_DEV_KERN_2) ? own->loops : 0;
}

static void launch_salt_record (hc_device_param_t *device_param, const u32 slot, const u32 loops, const double exec_us)
{
  if (device_param->launch_salt == NULL) return;

  const u32 idx = launch_salt_idx (slot);

  if (idx == LAUNCH_SALT_KERNS) return;

  const u32 salt_pos = device_param->kernel_param.salt_pos_host;

  const u32 chunk = device_param->launch_chunk;

  // a later launch of the kernel for the salt, which keeps the launch with the most loops as a position
  // does

  const bool again = (device_param->launch_last_salt[idx] == salt_pos) && (device_param->launch_last_chunk[idx] == chunk);

  if ((again == true) && (loops < device_param->launch_last_loops[idx])) return;

  device_param->launch_last_salt[idx]  = salt_pos;
  device_param->launch_last_chunk[idx] = chunk;
  device_param->launch_last_loops[idx] = loops;
  device_param->launch_last_us[idx]    = (float) exec_us;

  if (again == true) return;

  const u32 kind = device_param->launch_chunk_kind;

  const u64 num    = device_param->kernel_param.gid_max;
  const u32 il_cnt = device_param->kernel_param.il_cnt;

  launch_salt_t *records = &device_param->launch_salt[kind * device_param->launch_salt_cnt];

  // The records of this kind were taken at another launch size. A fast hash runs the same work items
  // over a different number of amplifier items when a chunk is cut short or a new mask begins, and a
  // slow hash builds a different number of candidates. A shorter launch must not inherit the time of a
  // full one.

  if ((device_param->launch_salt_num[kind] != num) || (device_param->launch_salt_il[kind] != il_cnt))
  {
    memset (records, 0, device_param->launch_salt_cnt * sizeof (launch_salt_t));

    device_param->launch_salt_num[kind] = num;
    device_param->launch_salt_il[kind]  = il_cnt;
  }

  launch_salt_t *own = &records[salt_pos];

  // How much this chunk changed the cost since the salt's record, per loop for a loop launch. A launch
  // too short to be slept through measures mostly noise. The factor only ever shortens a prediction. One
  // that is too short polls for the rest, and one that is too long leaves the device idle.

  if ((own->us[idx] >= LAUNCH_POLL_MIN_US) && (exec_us >= LAUNCH_POLL_MIN_US))
  {
    double factor = exec_us / own->us[idx];

    if ((slot == HC_DEV_KERN_2) && (own->loops > 0) && (loops > 0)) factor = (factor * own->loops) / loops;

    device_param->launch_factor[idx]       = (float) MIN (factor, 1);
    device_param->launch_factor_chunk[idx] = chunk;
  }

  own->us[idx] = (float) exec_us;

  if (slot == HC_DEV_KERN_2) own->loops = loops;
}

// Salts of different iteration counts take turns at the same loop position, and the last launch of a
// salt runs fewer loops than a full one. So a loop position keeps the launch with the most loops it
// has seen, and a launch with fewer scales that time down. Sleeping for the full time would wake the
// host after a short launch has ended, and the device would sit idle until then. Until the longest
// launch has been seen, a longer one sleeps for the recorded time and polls for the rest.
//
// On CUDA a loop position this shape has not reached yet takes the last loop launch of the same kernel
// instead, scaled the same way. cuda_event_done has no blocking sync, so a launch without a prediction
// spins in cuEventSynchronize () for as long as it runs. Without the borrowed time, every loop launch
// of the first salt after a shape change would do so, and with it only the first one does.
//
// A launch without a loop count, which includes every fast hash launch, borrows nothing, because there
// is no count to scale the borrowed time by. Neither does the loop extended kernel, whose time does not
// follow its loop count: VeraCrypt runs the header check only in a launch that crosses a PIM boundary.
// HIP and OpenCL keep the recorded times alone. HIP sleeps in its synchronize
// (hipDeviceScheduleBlockingSync), and OpenCL leaves the wait to the runtime. On both, a borrowed
// prediction under twice the margin would be polled to its end instead, which costs CPU time.

static double launch_expected_us (const hc_device_param_t *device_param, const u32 slot, const u32 iterationm, const u32 loops)
{
  double recorded_us = device_param->exec_us_prev[slot][iterationm];

  u32 recorded_loops = device_param->exec_loops_prev[slot][iterationm];

  launch_salt_expected (device_param, slot, &recorded_us, &recorded_loops);

  if ((recorded_us == 0) && (loops > 0) && (slot != HC_DEV_KERN_2E) && (device_param->is_cuda == true))
  {
    recorded_us    = device_param->exec_us_last[slot];
    recorded_loops = device_param->exec_loops_last[slot];
  }

  if (loops >= recorded_loops) return recorded_us;

  const double expected_us = (recorded_us * loops) / recorded_loops;

  return expected_us;
}

static void launch_record (hc_device_param_t *device_param, const u32 slot, const u32 iterationm, const u32 loops, const double exec_us)
{
  launch_salt_record (device_param, slot, loops, exec_us);

  device_param->exec_us_last[slot]    = (float) exec_us;
  device_param->exec_loops_last[slot] = loops;

  if (device_param->exec_loops_prev[slot][iterationm] > loops) return;

  device_param->exec_us_prev[slot][iterationm]    = (float) exec_us;
  device_param->exec_loops_prev[slot][iterationm] = loops;
}

// The salts a launch is tested against in turn. -a 9 takes each work item's salt from its position in
// the batch, so one launch serves every salt of the batch and there is a single turn.

u32 salts_in_turn (const hashcat_ctx_t *hashcat_ctx)
{
  const hashes_t       *hashes       = hashcat_ctx->hashes;
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->attack_mode == ATTACK_MODE_ASSOCIATION) return 1;

  return hashes->salts_cnt;
}

// Whether a device tests many salts of the list in one launch, which a module declares for its kernels
// in module_salt_sweep (). Only a fast hash can, because a slow hash keeps state for one salt from one
// kernel to the next. -a 9 is left out, since each of its launches already serves every salt of its
// batch, and --stdout launches nothing.

static bool salt_sweep_wanted (const hashcat_ctx_t *hashcat_ctx, const hc_device_param_t *device_param)
{
  const hashconfig_t         *hashconfig         = hashcat_ctx->hashconfig;
  const hashes_t             *hashes             = hashcat_ctx->hashes;
  const module_ctx_t         *module_ctx         = hashcat_ctx->module_ctx;
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  if (module_ctx->module_salt_sweep == MODULE_DEFAULT) return false;

  // the list of live salts reaches the kernel through the extra0 argument, so a mode with an
  // extra buffer of its own cannot sweep

  if (module_ctx->module_extra_buffer_size != MODULE_DEFAULT) return false;

  if (hashconfig->attack_exec != ATTACK_EXEC_INSIDE_KERNEL) return false;

  if (user_options->attack_mode == ATTACK_MODE_ASSOCIATION) return false;

  if (user_options->stdout_flag == true) return false;

  const bool salt_sweep = module_ctx->module_salt_sweep (hashconfig, user_options, user_options_extra, hashes, device_param);

  return salt_sweep;
}

// Whether this session loads the run kernels beside the single-hash ones: a mode that has them, a
// single hash, and a brute-force attack on the device, which is the one kernel file that carries
// them. --slow-candidates builds the straight kernel file and so has none to load.

bool run_kernels_wanted (hashcat_ctx_t *hashcat_ctx)
{
  const hashconfig_t         *hashconfig         = hashcat_ctx->hashconfig;
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  if ((hashconfig->opts_type & OPTS_TYPE_RUN_KERNEL) == 0) return false;

  if ((hashconfig->opti_type & OPTI_TYPE_SINGLE_HASH) == 0) return false;

  if (user_options_extra->attack_kern != ATTACK_KERN_BF) return false;

  if (user_options->slow_candidates == true) return false;

  // a big-endian mode puts its first position in the high byte of w0, where no run forms

  if (hashconfig->opts_type & (OPTS_TYPE_PT_GENERATE_BE | OPTS_TYPE_PT_UTF16BE)) return false;

  return true;
}

// Which kernel a run index launches. A session with run kernels launches them for a mask whose right
// side holds all four bytes of w0 and keeps their low bytes fixed for at least two vectors of
// candidates, which is what the kernel's handling of a vector that straddles two runs relies on.
// Every other case keeps the single-hash kernel, which is unchanged.

hc_dev_kern_t run_kernel_slot (hashcat_ctx_t *hashcat_ctx, const hc_device_param_t *device_param, const u32 kern_run)
{
  const mask_ctx_t *mask_ctx = hashcat_ctx->mask_ctx;

  const hc_dev_kern_t slot = kern_run_to_slot (kern_run);

  if (run_kernels_wanted (hashcat_ctx) == false) return slot;

  if (device_param->kernel_params_mp_r_buf32[4] != 4) return slot;

  const u32 run_min = MAX (2, 2 * (u32) device_param->vector_width);

  if (mask_ctx->bfs_run < run_min) return slot;

  if (slot == HC_DEV_KERN_1) return HC_DEV_KERN_1R;
  if (slot == HC_DEV_KERN_2) return HC_DEV_KERN_2R;
  if (slot == HC_DEV_KERN_3) return HC_DEV_KERN_3R;

  return slot;
}

int run_kernel (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u32 kern_run, const u64 pws_pos, const u64 num_base, const u32 event_update, const u32 iteration, const bool is_autotune)
{
  // The device engine spreads one cell across several waves, as many as its rectangle needs at a fixed
  // number of candidates a work item, so one base word is no longer a fixed number of work items.
  // Only the launch changes: every count the run reports, and every buffer the launch reads, stays
  // indexed by base word, and the kernel searches the cells for the one its own id falls in.

  u64 num = num_base;

  if (hashcat_ctx->user_options_extra->attack_kern == ATTACK_KERN_PCFG)
  {
    if ((kern_run == KERN_RUN_1) || (kern_run == KERN_RUN_2) || (kern_run == KERN_RUN_3) || (kern_run == KERN_RUN_4))
    {
      // Cells and base words are both indexed from the start of the batch, where pws_pos is this
      // batch's offset into the whole run and indexes neither.

      const u64 stride = pcfg_launch_stride (device_param, num_base);

      num = (stride > 0) ? (num_base * stride) : pcfg_launch_items (device_param, num_base);

      device_param->kernel_param.pcfg_lane_stride = stride;
    }
  }

  const hashconfig_t   *hashconfig   = hashcat_ctx->hashconfig;
  const status_ctx_t   *status_ctx   = hashcat_ctx->status_ctx;

  const hc_dev_kern_t slot = run_kernel_slot (hashcat_ctx, device_param, kern_run);

  if (slot == HC_DEV_KERN_CNT) return -1;

  u64 kernel_threads = device_param->kernel_wgs[slot];

  u64 dynamic_shared_mem = device_param->kernel_dynamic_local_mem_size[slot];

  if ((hashconfig->opts_type & OPTS_TYPE_DYNAMIC_SHARED) == 0)
  {
    dynamic_shared_mem = 0;
  }

  //if (device_param->is_cuda == true)
  //{
    //if ((device_param->kernel_dynamic_local_mem_size[HC_DEV_KERN_MEMSET] % device_param->device_local_mem_size) == 0)
    //{
      // this is the case Compute Capability 7.5
      // there is also Compute Capability 7.0 which offers a larger dynamic local size access
      // however, if it's an exact multiple the driver can optimize this for us more efficient

      //dynamic_shared_mem = 0;
    //}
  //}

  kernel_threads = MIN (kernel_threads, device_param->kernel_threads);

  // autotune measures full launches at the tuned thread count, which is what it fits its model to

  if (is_autotune == false) kernel_threads = launch_threads_short_batch (hashconfig, device_param, kern_run, num, kernel_threads);

  // A DIMY kernel runs salt_dimy rows of kernel_threads work items in one block, but the compiled
  // kernel can allow fewer threads per block than that, and the launch then fails. The kernels step
  // through their lanes by the row count, so fewer rows cost rounds. Take the fewest rounds the
  // kernel allows and spread the rows evenly over them.

  u32 dimy = 1;

  if (hashconfig->opti_type & (OPTI_TYPE_SLOW_HASH_DIMY_INIT | OPTI_TYPE_SLOW_HASH_DIMY_LOOP | OPTI_TYPE_SLOW_HASH_DIMY_COMP))
  {
    const u32 salt_dimy = launch_salt_dimy (hashcat_ctx, device_param, pws_pos, num);

    dimy = salt_dimy;

    const u32 dimy_max = MAX (device_param->kernel_wgs[slot] / MAX (kernel_threads, 1), 1);

    if (dimy > dimy_max)
    {
      const u32 dimy_rounds = CEILDIV (salt_dimy, dimy_max);

      dimy = CEILDIV (salt_dimy, dimy_rounds);
    }
  }

  const kernel_exec_shape_t exec_shape =
  {
    .num                 = num,
    .threads             = MAX (kernel_threads, 1),
    .dimy                = dimy,
    .vector_width        = launch_vector_width (hashconfig, device_param, kern_run),
    .items_per_candidate = launch_items_per_candidate (device_param, kern_run, MAX (kernel_threads, 1)),
    .shared_mem          = dynamic_shared_mem,
  };

  // A shorter launch must not inherit the predicted wait of a full batch.

  if (memcmp (&device_param->exec_us_prev_shape[slot], &exec_shape, sizeof (exec_shape)) != 0)
  {
    memset (device_param->exec_us_prev[slot],    0, sizeof (device_param->exec_us_prev[slot]));
    memset (device_param->exec_loops_prev[slot], 0, sizeof (device_param->exec_loops_prev[slot]));

    device_param->exec_us_last[slot]    = 0;
    device_param->exec_loops_last[slot] = 0;

    device_param->exec_us_prev_shape[slot] = exec_shape;
  }

  // Only the loop launches of a slow hash run loop_cnt loops. A fast hash kernel ignores loop_cnt, which
  // keeps whatever autotune left in it. A slow hash launch that passes no event_update is not a loop
  // launch either. Every other launch therefore counts as having none.

  const bool has_loops = (event_update != 0) && (hashconfig->attack_exec == ATTACK_EXEC_OUTSIDE_KERNEL);

  const u32 launch_loops = (has_loops == true) ? (u32) device_param->kernel_param.loop_cnt : 0;

  device_param->kernel_param.pws_pos = pws_pos;
  device_param->kernel_param.gid_max = num;

  // where this launch's right words sit in their run, for a run kernel

  if ((slot == HC_DEV_KERN_1R) || (slot == HC_DEV_KERN_2R) || (slot == HC_DEV_KERN_3R))
  {
    const mask_ctx_t *mask_ctx = hashcat_ctx->mask_ctx;

    device_param->kernel_param.run_len  = mask_ctx->bfs_run;
    device_param->kernel_param.run_pos  = (u32) (device_param->kernel_params_mp_r_buf64[3] % mask_ctx->bfs_run);
    device_param->kernel_param.run_mask = mask_ctx->bfs_run_mask;
  }

  // Only a pinned launch below copies the crack count back to the host and marks the copy valid. Any
  // other launch, such as one issued while paused or stopping, leaves the copy stale. check_cracked ()
  // then reads the count from the device.

  device_param->launch_result_valid = false;

  u64 num_elements = num;

  if (device_param->is_cuda == true)
  {
    CUfunction cuda_function = device_param->cuda_function[slot];

    // Autotune and the self test keep the synchronous path, they time and read things of their own.

    const bool pinned = (is_autotune == false) && (status_ctx->devices_status == STATUS_RUNNING) && (device_param->launch_param_host != NULL) && (device_param->launch_result_host != NULL);

    if (pinned == true)
    {
      memcpy (device_param->launch_param_host, &device_param->kernel_param, device_param->size_kernel_params);

      if (hc_cuMemcpyHtoDAsync (hashcat_ctx, device_param->d_buf[HC_DEV_BUF_KERNEL_PARAM].cuda, device_param->launch_param_host, device_param->size_kernel_params, device_param->cuda_stream) == -1) return -1;
    }
    else
    {
      if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_KERNEL_PARAM], 0, &device_param->kernel_param, device_param->size_kernel_params) == -1) return -1;
    }

    if (hc_cuFuncSetAttribute (hashcat_ctx, cuda_function, CU_FUNC_ATTRIBUTE_MAX_DYNAMIC_SHARED_SIZE_BYTES, dynamic_shared_mem) == -1) return -1;

    // How the SM's on-chip memory is split between shared memory and L1, for the device engine only.
    //
    // The device engine holds its candidate in an array addressed at a runtime byte offset, so the array
    // is scratch rather than registers, and every position reads all sixteen of its words back out of
    // it. At full occupancy that is ninety eight kilobytes of scratch per SM, and an Ada SM left to
    // itself gives shared memory a hundred and two of its hundred and twenty eight kilobytes and L1
    // the remaining twenty five. Nsight Compute on an RTX 4090 put the L1 hit rate at 28% and L2 at
    // 92% busy on a kernel doing no DRAM traffic at all: the array was missing L1 and the launch was
    // running against L2 bandwidth rather than against arithmetic.
    //
    // The kernel asks for no dynamic shared memory and its static shared is a couple of kilobytes a
    // block, so a smaller shared partition costs it nothing and the L1 it frees is what the scratch
    // array wants. The split is a preference and the driver still guarantees the static shared.

    if (hashcat_ctx->user_options_extra->attack_kern == ATTACK_KERN_PCFG)
    {
      const int carveout = pcfg_carveout ();

      if (carveout != PCFG_CARVEOUT_NONE)
      {
        if (hc_cuFuncSetAttribute (hashcat_ctx, cuda_function, CU_FUNC_ATTRIBUTE_PREFERRED_SHARED_MEMORY_CARVEOUT, carveout) == -1) return -1;
      }
    }

    if (kernel_threads == 0) kernel_threads = 1;

    if ((hashconfig->opts_type & OPTS_TYPE_THREAD_MULTI_DISABLE) == 0)
    {
      num_elements = CEILDIV (num_elements, kernel_threads);
    }
    else
    {
      num_elements = CEILDIV (num_elements * launch_items_per_candidate (device_param, kern_run, kernel_threads), kernel_threads);
    }

    if (kern_run == KERN_RUN_1)
    {
      if (hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_SIMD_INIT)
      {
        num_elements = CEILDIV (num_elements, device_param->vector_width);
      }
    }
    else if (kern_run == KERN_RUN_2)
    {
      if (hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_SIMD_LOOP)
      {
        num_elements = CEILDIV (num_elements, device_param->vector_width);
      }
    }
    else if (kern_run == KERN_RUN_3)
    {
      if (hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_SIMD_COMP)
      {
        num_elements = CEILDIV (num_elements, device_param->vector_width);
      }
    }
    else if (kern_run == KERN_RUN_INIT2)
    {
      if (hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_SIMD_INIT2)
      {
        num_elements = CEILDIV (num_elements, device_param->vector_width);
      }
    }
    else if (kern_run == KERN_RUN_LOOP2)
    {
      if (hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_SIMD_LOOP2)
      {
        num_elements = CEILDIV (num_elements, device_param->vector_width);
      }
    }

    u32 gridDimX = num_elements;
    u32 gridDimY = 1;
    u32 gridDimZ = 1;

    u32 blockDimX = kernel_threads;
    u32 blockDimY = 1;
    u32 blockDimZ = 1;

    if ((hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_DIMY_INIT) && (kern_run == KERN_RUN_1))
      blockDimY = dimy;
    if ((hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_DIMY_LOOP) && (kern_run == KERN_RUN_2))
      blockDimY = dimy;
    if ((hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_DIMY_COMP) && (kern_run == KERN_RUN_3))
      blockDimY = dimy;

    if ((is_autotune == true) && (device_param->at_warm == false))
    {
      if (hc_cuLaunchKernel (hashcat_ctx, cuda_function, gridDimX, gridDimY, gridDimZ, blockDimX, blockDimY, blockDimZ, dynamic_shared_mem, device_param->cuda_stream, device_param->kernel_params, NULL) == -1) return -1;
    }

    if (hc_cuEventRecord (hashcat_ctx, device_param->cuda_event1, device_param->cuda_stream) == -1) return -1;

    if (hc_cuLaunchKernel (hashcat_ctx, cuda_function, gridDimX, gridDimY, gridDimZ, blockDimX, blockDimY, blockDimZ, dynamic_shared_mem, device_param->cuda_stream, device_param->kernel_params, NULL) == -1) return -1;

    if (hc_cuEventRecord (hashcat_ctx, device_param->cuda_event2, device_param->cuda_stream) == -1) return -1;

    // The stream runs in order, so the count copied in behind the launch is complete once the launch
    // is, and check_cracked () reads it from host memory.

    CUevent done = device_param->cuda_event2;

    const u32 iterationm = iteration % EXPECTED_ITERATIONS;

    if (pinned == true)
    {
      if (hc_cuMemcpyDtoHAsync (hashcat_ctx, device_param->launch_result_host, device_param->d_buf[HC_DEV_BUF_RESULT].cuda, sizeof (u32), device_param->cuda_stream) == -1) return -1;

      if (hc_cuEventRecord (hashcat_ctx, device_param->cuda_event_done, device_param->cuda_stream) == -1) return -1;

      done = device_param->cuda_event_done;

      launch_wait (hashcat_ctx, device_param, launch_expected_us (device_param, slot, iterationm, launch_loops), NULL);
    }

    if (hc_cuEventSynchronize (hashcat_ctx, done) == -1) return -1;

    float exec_ms;

    if (hc_cuEventElapsedTime (hashcat_ctx, &exec_ms, device_param->cuda_event1, device_param->cuda_event2) == -1) return -1;

    if (pinned == true)
    {
      device_param->launch_result_valid = true;

      launch_record (device_param, slot, iterationm, launch_loops, exec_ms * 1000);
    }

    if (event_update)
    {
      u32 exec_pos = device_param->exec_pos;

      device_param->exec_msec[exec_pos] = exec_ms;

      exec_pos++;

      if (exec_pos == EXEC_CACHE)
      {
        exec_pos = 0;
      }

      device_param->exec_pos = exec_pos;
    }
  }

  if (device_param->is_hip == true)
  {
    hipFunction_t hip_function = device_param->hip_function[slot];

    const bool pinned = (is_autotune == false) && (status_ctx->devices_status == STATUS_RUNNING) && (device_param->launch_param_host != NULL) && (device_param->launch_result_host != NULL);

    if (pinned == true)
    {
      memcpy (device_param->launch_param_host, &device_param->kernel_param, device_param->size_kernel_params);

      if (hc_hipMemcpyHtoDAsync (hashcat_ctx, device_param->d_buf[HC_DEV_BUF_KERNEL_PARAM].hip, device_param->launch_param_host, device_param->size_kernel_params, device_param->hip_stream) == -1) return -1;
    }
    else
    {
      if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_KERNEL_PARAM], 0, &device_param->kernel_param, device_param->size_kernel_params) == -1) return -1;
    }

    //if (hc_hipFuncSetAttribute (hashcat_ctx, hip_function, HIP_FUNC_ATTRIBUTE_MAX_DYNAMIC_SHARED_SIZE_BYTES, dynamic_shared_mem) == -1) return -1;

    if (kernel_threads == 0) kernel_threads = 1;

    if ((hashconfig->opts_type & OPTS_TYPE_THREAD_MULTI_DISABLE) == 0)
    {
      num_elements = CEILDIV (num_elements, kernel_threads);
    }
    else
    {
      num_elements = CEILDIV (num_elements * launch_items_per_candidate (device_param, kern_run, kernel_threads), kernel_threads);
    }

    if (kern_run == KERN_RUN_1)
    {
      if (hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_SIMD_INIT)
      {
        num_elements = CEILDIV (num_elements, device_param->vector_width);
      }
    }
    else if (kern_run == KERN_RUN_2)
    {
      if (hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_SIMD_LOOP)
      {
        num_elements = CEILDIV (num_elements, device_param->vector_width);
      }
    }
    else if (kern_run == KERN_RUN_3)
    {
      if (hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_SIMD_COMP)
      {
        num_elements = CEILDIV (num_elements, device_param->vector_width);
      }
    }
    else if (kern_run == KERN_RUN_INIT2)
    {
      if (hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_SIMD_INIT2)
      {
        num_elements = CEILDIV (num_elements, device_param->vector_width);
      }
    }
    else if (kern_run == KERN_RUN_LOOP2)
    {
      if (hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_SIMD_LOOP2)
      {
        num_elements = CEILDIV (num_elements, device_param->vector_width);
      }
    }

    u32 gridDimX = num_elements;
    u32 gridDimY = 1;
    u32 gridDimZ = 1;

    u32 blockDimX = kernel_threads;
    u32 blockDimY = 1;
    u32 blockDimZ = 1;

    if ((hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_DIMY_INIT) && (kern_run == KERN_RUN_1))
      blockDimY = dimy;
    if ((hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_DIMY_LOOP) && (kern_run == KERN_RUN_2))
      blockDimY = dimy;
    if ((hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_DIMY_COMP) && (kern_run == KERN_RUN_3))
      blockDimY = dimy;

    //printf ("%d %d %d %d %d %d %d\n", kern_run, gridDimX, gridDimY, gridDimZ, blockDimX, blockDimY, blockDimZ);

    if ((is_autotune == true) && (device_param->at_warm == false))
    {
      if (hc_hipLaunchKernel (hashcat_ctx, hip_function, gridDimX, gridDimY, gridDimZ, blockDimX, blockDimY, blockDimZ, dynamic_shared_mem, device_param->hip_stream, device_param->kernel_params, NULL) == -1) return -1;
    }

    if (hc_hipEventRecord (hashcat_ctx, device_param->hip_event1, device_param->hip_stream) == -1) return -1;

    if (hc_hipLaunchKernel (hashcat_ctx, hip_function, gridDimX, gridDimY, gridDimZ, blockDimX, blockDimY, blockDimZ, dynamic_shared_mem, device_param->hip_stream, device_param->kernel_params, NULL) == -1) return -1;

    if (hc_hipEventRecord (hashcat_ctx, device_param->hip_event2, device_param->hip_stream) == -1) return -1;

    hipEvent_t done = device_param->hip_event2;

    const u32 iterationm = iteration % EXPECTED_ITERATIONS;

    if (pinned == true)
    {
      if (hc_hipMemcpyDtoHAsync (hashcat_ctx, device_param->launch_result_host, device_param->d_buf[HC_DEV_BUF_RESULT].hip, sizeof (u32), device_param->hip_stream) == -1) return -1;

      if (hc_hipEventRecord (hashcat_ctx, device_param->hip_event_done, device_param->hip_stream) == -1) return -1;

      done = device_param->hip_event_done;

      launch_wait (hashcat_ctx, device_param, launch_expected_us (device_param, slot, iterationm, launch_loops), NULL);
    }

    if (hc_hipEventSynchronize (hashcat_ctx, done) == -1) return -1;

    float exec_ms;

    if (hc_hipEventElapsedTime (hashcat_ctx, &exec_ms, device_param->hip_event1, device_param->hip_event2) == -1) return -1;

    if (pinned == true)
    {
      device_param->launch_result_valid = true;

      launch_record (device_param, slot, iterationm, launch_loops, exec_ms * 1000);
    }

    if (event_update)
    {
      u32 exec_pos = device_param->exec_pos;

      device_param->exec_msec[exec_pos] = exec_ms;

      exec_pos++;

      if (exec_pos == EXEC_CACHE)
      {
        exec_pos = 0;
      }

      device_param->exec_pos = exec_pos;
    }
  }

  #if defined (__APPLE__)
  if (device_param->is_metal == true)
  {
    mtl_command_encoder metal_command_encoder = NULL;
    mtl_command_buffer  metal_command_buffer = NULL;
    mtl_pipeline        metal_pipeline = device_param->metal_pipeline[slot];

    if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_KERNEL_PARAM], 0, &device_param->kernel_param, device_param->size_kernel_params) == -1) return -1;

    if (hc_mtlEncodeComputeCommand_pre (hashcat_ctx, device_param, metal_pipeline, device_param->metal_command_queue, &metal_command_buffer, &metal_command_encoder) == -1) return -1;

    // kernel_params[24] is the last of the shared list and the device engine adds the ones behind it,
    // so this has to be counted the same way as the OpenCL path below. An encoder that stops short
    // leaves an argument bound to nothing at all.

    const u32 kernel_params_max = (hashcat_ctx->user_options_extra->attack_kern == ATTACK_KERN_PCFG) ? (26 + PCFG_POOL_PARTS) : 24;

    // all buffers must be allocated
    for (u32 i = 0; i <= kernel_params_max; i++)
    {
      if (device_param->kernel_params[i] == NULL)
      {
        if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, i, device_param->metal_fake_buf.buf_ptr, NULL, 0) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);
      }
      else
      {
        if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, i, device_param->kernel_params[i], NULL, 0) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);
      }
    }

    if (kernel_threads == 0) kernel_threads = 1;

    if ((hashconfig->opts_type & OPTS_TYPE_THREAD_MULTI_DISABLE) == 0)
    {
      num_elements = round_up_multiple_32 (num_elements, kernel_threads);
    }

    if (kern_run == KERN_RUN_1)
    {
      if (hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_SIMD_INIT)
      {
        num_elements = CEILDIV (num_elements, device_param->vector_width);
      }
    }
    else if (kern_run == KERN_RUN_2)
    {
      if (hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_SIMD_LOOP)
      {
        num_elements = CEILDIV (num_elements, device_param->vector_width);
      }
    }
    else if (kern_run == KERN_RUN_3)
    {
      if (hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_SIMD_COMP)
      {
        num_elements = CEILDIV (num_elements, device_param->vector_width);
      }
    }
    else if (kern_run == KERN_RUN_INIT2)
    {
      if (hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_SIMD_INIT2)
      {
        num_elements = CEILDIV (num_elements, device_param->vector_width);
      }
    }
    else if (kern_run == KERN_RUN_LOOP2)
    {
      if (hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_SIMD_LOOP2)
      {
        num_elements = CEILDIV (num_elements, device_param->vector_width);
      }
    }

    if ((hashconfig->opts_type & OPTS_TYPE_THREAD_MULTI_DISABLE) == 0)
    {
      num_elements = round_up_multiple_32 (num_elements, kernel_threads);
    }
    else
    {
      num_elements = round_up_multiple_32 (num_elements * launch_items_per_candidate (device_param, kern_run, kernel_threads), kernel_threads);
    }

    unsigned int work_dim = 1;

    size_t global_work_size[3] = { num_elements,   1, 1 };
    size_t local_work_size[3]  = { kernel_threads, 1, 1 };

    if ((hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_DIMY_INIT) && (kern_run == KERN_RUN_1))
    {
      global_work_size[1] = local_work_size[1] = dimy;
      work_dim = 2;
    }

    if ((hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_DIMY_LOOP) && (kern_run == KERN_RUN_2))
    {
      global_work_size[1] = local_work_size[1] = dimy;
      work_dim = 2;
    }

    if ((hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_DIMY_COMP) && (kern_run == KERN_RUN_3))
    {
      global_work_size[1] = local_work_size[1] = dimy;
      work_dim = 2;
    }

    double ms = 0;

    if ((is_autotune == true) && (device_param->at_warm == false))
    {
      hc_mtlEncodeComputeCommand (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer, work_dim, global_work_size, local_work_size, &ms);

      // hc_mtlEncodeComputeCommand_pre() must be called before every hc_mtlEncodeComputeCommand()
      if (hc_mtlEncodeComputeCommand_pre (hashcat_ctx, device_param, metal_pipeline, device_param->metal_command_queue, &metal_command_buffer, &metal_command_encoder) == -1) return -1;

      for (u32 i = 0; i <= kernel_params_max; i++)
      {
        if (device_param->kernel_params[i] == NULL)
        {
          if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, i, device_param->metal_fake_buf.buf_ptr, NULL, 0) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);
        }
        else
        {
          if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, i, device_param->kernel_params[i], NULL, 0) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);
        }
      }
    }

    if (hc_mtlEncodeComputeCommand (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer, work_dim, global_work_size, local_work_size, &ms) == -1) return -1;

    float exec_ms = (float) ms;

    if (event_update)
    {
      u32 exec_pos = device_param->exec_pos;

      device_param->exec_msec[exec_pos] = exec_ms;

      exec_pos++;

      if (exec_pos == EXEC_CACHE)
      {
        exec_pos = 0;
      }

      device_param->exec_pos = exec_pos;
    }
  }
  #endif // __APPLE__

  if (device_param->is_opencl == true)
  {
    cl_kernel opencl_kernel = device_param->opencl_kernel[slot];

    // The device engine kernel is the only one that declares more than the shared parameter list, so it is
    // the only one whose extra arguments may be set. Setting them on any other kernel is an error from
    // the runtime, not a no-op.

    // kernel_params[24] is the last of the shared list, and the device engine adds the cells at 25, the
    // pool in as many buffers as it took at 26, and the wave map after them. Stopping short leaves an
    // argument unbound, so an OpenCL device reads whatever that slot happened to hold and every work
    // item looks up the wrong cell. CUDA and HIP pass the whole array and were never affected, which
    // is why it was not seen.

    const u32 kernel_params_max = (hashcat_ctx->user_options_extra->attack_kern == ATTACK_KERN_PCFG) ? (26 + PCFG_POOL_PARTS) : 24;

    for (u32 i = 0; i <= kernel_params_max; i++)
    {
      if (hc_clSetKernelArg (hashcat_ctx, opencl_kernel, i, sizeof (cl_mem), device_param->kernel_params[i]) == -1) return -1;
    }

    // A CPU device has no idle device to wait for.

    const bool pinned = (is_autotune == false) && (status_ctx->devices_status == STATUS_RUNNING) && ((device_param->opencl_device_type & CL_DEVICE_TYPE_CPU) == 0) && (device_param->launch_param_host != NULL) && (device_param->launch_result_host != NULL);

    if (pinned == true)
    {
      memcpy (device_param->launch_param_host, &device_param->kernel_param, device_param->size_kernel_params);

      if (hc_clEnqueueWriteBuffer (hashcat_ctx, device_param->opencl_command_queue, device_param->d_buf[HC_DEV_BUF_KERNEL_PARAM].opencl, CL_FALSE, 0, device_param->size_kernel_params, device_param->launch_param_host, 0, NULL, NULL) == -1) return -1;
    }
    else
    {
      if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_KERNEL_PARAM], 0, &device_param->kernel_param, device_param->size_kernel_params) == -1) return -1;
    }

    /*
    for (u32 i = 24; i <= 34; i++)
    {
      if (hc_clSetKernelArg (hashcat_ctx, opencl_kernel, i, sizeof (cl_uint), device_param->kernel_params[i]) == -1) return -1;
    }

    for (u32 i = 35; i <= 36; i++)
    {
      if (hc_clSetKernelArg (hashcat_ctx, opencl_kernel, i, sizeof (cl_ulong), device_param->kernel_params[i]) == -1) return -1;
    }
    */

    if ((hashconfig->opts_type & OPTS_TYPE_THREAD_MULTI_DISABLE) == 0)
    {
      num_elements = round_up_multiple_64 (num_elements, kernel_threads);
    }

    cl_event opencl_event;

    if (kern_run == KERN_RUN_1)
    {
      if (hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_SIMD_INIT)
      {
        num_elements = CEILDIV (num_elements, device_param->vector_width);
      }
    }
    else if (kern_run == KERN_RUN_2)
    {
      if (hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_SIMD_LOOP)
      {
        num_elements = CEILDIV (num_elements, device_param->vector_width);
      }
    }
    else if (kern_run == KERN_RUN_3)
    {
      if (hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_SIMD_COMP)
      {
        num_elements = CEILDIV (num_elements, device_param->vector_width);
      }
    }
    else if (kern_run == KERN_RUN_INIT2)
    {
      if (hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_SIMD_INIT2)
      {
        num_elements = CEILDIV (num_elements, device_param->vector_width);
      }
    }
    else if (kern_run == KERN_RUN_LOOP2)
    {
      if (hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_SIMD_LOOP2)
      {
        num_elements = CEILDIV (num_elements, device_param->vector_width);
      }
    }

    if ((hashconfig->opts_type & OPTS_TYPE_THREAD_MULTI_DISABLE) == 0)
    {
      num_elements = round_up_multiple_64 (num_elements, kernel_threads);
    }
    else
    {
      num_elements = round_up_multiple_64 (num_elements * launch_items_per_candidate (device_param, kern_run, kernel_threads), kernel_threads);
    }

    size_t global_work_size[3] = { num_elements,   1, 1 };
    size_t local_work_size[3]  = { kernel_threads, 1, 1 };

    cl_uint work_dim = 1;

    if ((hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_DIMY_INIT) && (kern_run == KERN_RUN_1))
    {
      global_work_size[1] = local_work_size[1] = dimy;
      work_dim = 2;
    }

    if ((hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_DIMY_LOOP) && (kern_run == KERN_RUN_2))
    {
      global_work_size[1] = local_work_size[1] = dimy;
      work_dim = 2;
    }

    if ((hashconfig->opti_type & OPTI_TYPE_SLOW_HASH_DIMY_COMP) && (kern_run == KERN_RUN_3))
    {
      global_work_size[1] = local_work_size[1] = dimy;
      work_dim = 2;
    }

    if ((is_autotune == true) && (device_param->at_warm == false))
    {
      // This event is never read: the enqueue below overwrites the handle before anything looks at
      // it, and only that second one reaches hc_clReleaseEvent (). Asking for none leaves nothing
      // to leak.

      if (hc_clEnqueueNDRangeKernel (hashcat_ctx, device_param->opencl_command_queue, opencl_kernel, work_dim, NULL, global_work_size, local_work_size, 0, NULL, NULL) == -1) return -1;
    }

    if (hc_clEnqueueNDRangeKernel (hashcat_ctx, device_param->opencl_command_queue, opencl_kernel, work_dim, NULL, global_work_size, local_work_size, 0, NULL, &opencl_event) == -1) return -1;

    const u32 iterationm = iteration % EXPECTED_ITERATIONS;

    // The queue runs in order, so the crack count read behind the launch is complete once the launch
    // is, and check_cracked () reads it from host memory.

    if (pinned == true)
    {
      cl_event read_event = NULL;

      if (hc_clEnqueueReadBuffer (hashcat_ctx, device_param->opencl_command_queue, device_param->d_buf[HC_DEV_BUF_RESULT].opencl, CL_FALSE, 0, sizeof (u32), device_param->launch_result_host, 0, NULL, &read_event) == -1) return -1;

      if (hc_clFlush (hashcat_ctx, device_param->opencl_command_queue) == -1) return -1;

      launch_wait (hashcat_ctx, device_param, launch_expected_us (device_param, slot, iterationm, launch_loops), read_event);

      if (hc_clWaitForEvents (hashcat_ctx, 1, &read_event) == -1) return -1;

      if (hc_clReleaseEvent (hashcat_ctx, read_event) == -1) return -1;

      device_param->launch_result_valid = true;
    }

    if (hc_clWaitForEvents (hashcat_ctx, 1, &opencl_event) == -1) return -1;

    cl_ulong time_start;
    cl_ulong time_end;

    if (hc_clGetEventProfilingInfo (hashcat_ctx, opencl_event, CL_PROFILING_COMMAND_START, sizeof (time_start), &time_start, NULL) == -1) return -1;
    if (hc_clGetEventProfilingInfo (hashcat_ctx, opencl_event, CL_PROFILING_COMMAND_END,   sizeof (time_end),   &time_end,   NULL) == -1) return -1;

    const double exec_us = (double) (time_end - time_start) / 1000;

    if (pinned == true)
    {
      if (status_ctx->devices_status == STATUS_RUNNING)
      {
        launch_record (device_param, slot, iterationm, launch_loops, exec_us);
      }
    }

    if (event_update)
    {
      u32 exec_pos = device_param->exec_pos;

      device_param->exec_msec[exec_pos] = exec_us / 1000;

      exec_pos++;

      if (exec_pos == EXEC_CACHE)
      {
        exec_pos = 0;
      }

      device_param->exec_pos = exec_pos;
    }

    if (hc_clReleaseEvent (hashcat_ctx, opencl_event) == -1) return -1;
  }

  return 0;
}

int run_bridge_loop (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u32 salt_pos, const u64 pws_cnt, MAYBE_UNUSED const u32 loop_pos, MAYBE_UNUSED const u32 loop_cnt, const u32 event_update)
{
  bridge_ctx_t *bridge_ctx = hashcat_ctx->bridge_ctx;
  hashconfig_t *hashconfig = hashcat_ctx->hashconfig;
  hashes_t     *hashes     = hashcat_ctx->hashes;

  // a bridge launch never enters the backend device's compute queue, so there are no
  // device events to time it with. take the host clock around the whole unit instead.
  // the transfers are included on purpose. they scale with pws_cnt and are part of
  // what one bridge loop actually costs.

  hc_timer_t timer_bridge;

  hc_timer_set (&timer_bridge);

  if (hc_dev_memcpy_d2h (hashcat_ctx, device_param, device_param->h_tmps, device_param->d_buf[HC_DEV_BUF_TMPS], 0, pws_cnt * hashconfig->tmp_size) == -1) return -1;

  if (hc_dev_synchronize (hashcat_ctx, device_param) == -1) return -1;

  hc_timer_t timer_stage = timer_bridge;

  pipe_acc (device_param, PIPE_XFER, &timer_stage);

  if (bridge_ctx->launch_loop (hashcat_ctx, bridge_ctx->platform_context, device_param, hashconfig, hashes, salt_pos, pws_cnt) == false)
  {
    bridges_failed (hashcat_ctx);

    return -1;
  }

  pipe_acc (device_param, PIPE_LAUNCH, &timer_stage);

  if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_TMPS], 0, device_param->h_tmps, pws_cnt * hashconfig->tmp_size) == -1) return -1;

  if (hc_dev_synchronize (hashcat_ctx, device_param) == -1) return -1;

  pipe_acc (device_param, PIPE_XFER, &timer_stage);

  const double exec_msec = hc_timer_get (timer_bridge);

  if (event_update)
  {
    u32 exec_pos = device_param->exec_pos;

    device_param->exec_msec[exec_pos] = exec_msec;

    exec_pos++;

    if (exec_pos == EXEC_CACHE)
    {
      exec_pos = 0;
    }

    device_param->exec_pos = exec_pos;
  }

  return 0;
}

int run_kernel_mp (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u32 kern_run, const u64 num)
{
  const hc_dev_kern_t slot = kern_run_mp_to_slot (kern_run);

  if (slot == HC_DEV_KERN_CNT) return -1;

  const u64 kernel_threads = device_param->kernel_wgs[slot];

  u64 num_elements = num;

  switch (kern_run)
  {
    case KERN_RUN_MP:   device_param->kernel_params_mp_buf64[8]   = num; break;
    case KERN_RUN_MP_R: device_param->kernel_params_mp_r_buf64[8] = num; break;
    case KERN_RUN_MP_L: device_param->kernel_params_mp_l_buf64[9] = num; break;
  }

  if (device_param->is_cuda == true)
  {
    CUfunction cuda_function = device_param->cuda_function[slot];

    void **cuda_args = kernel_params_mp_with_id (device_param, kern_run);

    num_elements = CEILDIV (num_elements, kernel_threads);

    if (hc_cuLaunchKernel (hashcat_ctx, cuda_function, num_elements, 1, 1, kernel_threads, 1, 1, 0, device_param->cuda_stream, cuda_args, NULL) == -1) return -1;
  }

  if (device_param->is_hip == true)
  {
    hipFunction_t hip_function = device_param->hip_function[slot];

    void **hip_args = kernel_params_mp_with_id (device_param, kern_run);

    num_elements = CEILDIV (num_elements, kernel_threads);

    if (hc_hipLaunchKernel (hashcat_ctx, hip_function, num_elements, 1, 1, kernel_threads, 1, 1, 0, device_param->hip_stream, hip_args, NULL) == -1) return -1;
  }

  #if defined (__APPLE__)
  if (device_param->is_metal == true)
  {
    id metal_command_encoder = NULL;
    id metal_command_buffer  = NULL;

    id metal_pipeline = device_param->metal_pipeline[slot];

    if (hc_mtlEncodeComputeCommand_pre (hashcat_ctx, device_param, metal_pipeline, device_param->metal_command_queue, &metal_command_buffer, &metal_command_encoder) == -1) return -1;

    if (kern_run == KERN_RUN_MP)
    {
      for (int i = 0; i < 3; i++)
      {
        if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, i, device_param->kernel_params_mp[i], NULL, 0) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);
      }

      if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, 3, NULL, device_param->kernel_params_mp[3], sizeof (u64)) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);

      for (int i = 4; i < 8; i++)
      {
        if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, i, NULL, device_param->kernel_params_mp[i], sizeof (u32)) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);
      }

      if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, 8, NULL, device_param->kernel_params_mp[8], sizeof (u64)) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);
      if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, 9, NULL, device_param->kernel_params_mp[9], sizeof (u64)) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);
    }
    else if (kern_run == KERN_RUN_MP_R)
    {
      for (int i = 0; i < 3; i++)
      {
        if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, i, device_param->kernel_params_mp_r[i], NULL, 0) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);
      }

      if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, 3, NULL, device_param->kernel_params_mp_r[3], sizeof (u64)) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);

      for (int i = 4; i < 8; i++)
      {
        if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, i, NULL, device_param->kernel_params_mp_r[i], sizeof (u32)) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);
      }

      if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, 8, NULL, device_param->kernel_params_mp_r[8], sizeof (u64)) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);
    }
    else if (kern_run == KERN_RUN_MP_L)
    {
      for (int i = 0; i < 3; i++)
      {
        if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, i, device_param->kernel_params_mp_l[i], NULL, 0) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);
      }

      if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, 3, NULL, device_param->kernel_params_mp_l[3], sizeof (u64)) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);

      for (int i = 4; i < 9; i++)
      {
        if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, i, NULL, device_param->kernel_params_mp_l[i], sizeof (u32)) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);
      }

      if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0,  9, NULL, device_param->kernel_params_mp_l[ 9], sizeof (u64)) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);
      if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, 10, NULL, device_param->kernel_params_mp_l[10], sizeof (u64)) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);
    }

    num_elements = round_up_multiple_32 (num_elements, kernel_threads);

    const size_t global_work_size[3] = { num_elements,   1, 1 };
    const size_t local_work_size[3]  = { kernel_threads, 1, 1 };

    double ms = 0;

    if (hc_mtlEncodeComputeCommand (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer, 1, global_work_size, local_work_size, &ms) == -1) return -1;
  }
  #endif // __APPLE__

  if (device_param->is_opencl == true)
  {
    cl_kernel opencl_kernel = device_param->opencl_kernel[slot];

    switch (kern_run)
    {
      case KERN_RUN_MP:   if (hc_clSetKernelArg (hashcat_ctx, opencl_kernel, 3, sizeof (cl_ulong), device_param->kernel_params_mp[3]) == -1) return -1;
                          if (hc_clSetKernelArg (hashcat_ctx, opencl_kernel, 4, sizeof (cl_uint),  device_param->kernel_params_mp[4]) == -1) return -1;
                          if (hc_clSetKernelArg (hashcat_ctx, opencl_kernel, 5, sizeof (cl_uint),  device_param->kernel_params_mp[5]) == -1) return -1;
                          if (hc_clSetKernelArg (hashcat_ctx, opencl_kernel, 6, sizeof (cl_uint),  device_param->kernel_params_mp[6]) == -1) return -1;
                          if (hc_clSetKernelArg (hashcat_ctx, opencl_kernel, 7, sizeof (cl_uint),  device_param->kernel_params_mp[7]) == -1) return -1;
                          if (hc_clSetKernelArg (hashcat_ctx, opencl_kernel, 8, sizeof (cl_ulong), device_param->kernel_params_mp[8]) == -1) return -1;
                          if (hc_clSetKernelArg (hashcat_ctx, opencl_kernel, 9, sizeof (cl_ulong), device_param->kernel_params_mp[9]) == -1) return -1;
                          break;
      case KERN_RUN_MP_R: if (hc_clSetKernelArg (hashcat_ctx, opencl_kernel, 3, sizeof (cl_ulong), device_param->kernel_params_mp_r[3]) == -1) return -1;
                          if (hc_clSetKernelArg (hashcat_ctx, opencl_kernel, 4, sizeof (cl_uint),  device_param->kernel_params_mp_r[4]) == -1) return -1;
                          if (hc_clSetKernelArg (hashcat_ctx, opencl_kernel, 5, sizeof (cl_uint),  device_param->kernel_params_mp_r[5]) == -1) return -1;
                          if (hc_clSetKernelArg (hashcat_ctx, opencl_kernel, 6, sizeof (cl_uint),  device_param->kernel_params_mp_r[6]) == -1) return -1;
                          if (hc_clSetKernelArg (hashcat_ctx, opencl_kernel, 7, sizeof (cl_uint),  device_param->kernel_params_mp_r[7]) == -1) return -1;
                          if (hc_clSetKernelArg (hashcat_ctx, opencl_kernel, 8, sizeof (cl_ulong), device_param->kernel_params_mp_r[8]) == -1) return -1;
                          break;
      case KERN_RUN_MP_L: if (hc_clSetKernelArg (hashcat_ctx, opencl_kernel,  3, sizeof (cl_ulong), device_param->kernel_params_mp_l[ 3]) == -1) return -1;
                          if (hc_clSetKernelArg (hashcat_ctx, opencl_kernel,  4, sizeof (cl_uint),  device_param->kernel_params_mp_l[ 4]) == -1) return -1;
                          if (hc_clSetKernelArg (hashcat_ctx, opencl_kernel,  5, sizeof (cl_uint),  device_param->kernel_params_mp_l[ 5]) == -1) return -1;
                          if (hc_clSetKernelArg (hashcat_ctx, opencl_kernel,  6, sizeof (cl_uint),  device_param->kernel_params_mp_l[ 6]) == -1) return -1;
                          if (hc_clSetKernelArg (hashcat_ctx, opencl_kernel,  7, sizeof (cl_uint),  device_param->kernel_params_mp_l[ 7]) == -1) return -1;
                          if (hc_clSetKernelArg (hashcat_ctx, opencl_kernel,  8, sizeof (cl_uint),  device_param->kernel_params_mp_l[ 8]) == -1) return -1;
                          if (hc_clSetKernelArg (hashcat_ctx, opencl_kernel,  9, sizeof (cl_ulong), device_param->kernel_params_mp_l[ 9]) == -1) return -1;
                          if (hc_clSetKernelArg (hashcat_ctx, opencl_kernel, 10, sizeof (cl_ulong), device_param->kernel_params_mp_l[10]) == -1) return -1;
                          break;
    }

    num_elements = round_up_multiple_64 (num_elements, kernel_threads);

    const size_t global_work_size[3] = { num_elements,   1, 1 };
    const size_t local_work_size[3]  = { kernel_threads, 1, 1 };

    if (hc_clEnqueueNDRangeKernel (hashcat_ctx, device_param->opencl_command_queue, opencl_kernel, 1, NULL, global_work_size, local_work_size, 0, NULL, NULL) == -1) return -1;
  }

  return 0;
}

int run_kernel_tm (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param)
{
  const u64 num_elements = 1024; // fixed

  const u64 kernel_threads = MIN (num_elements, device_param->kernel_wgs[HC_DEV_KERN_TM]);

  if (device_param->is_cuda == true)
  {
    CUfunction cuda_function = device_param->cuda_function[HC_DEV_KERN_TM];

    if (hc_cuLaunchKernel (hashcat_ctx, cuda_function, num_elements / kernel_threads, 1, 1, kernel_threads, 1, 1, 0, device_param->cuda_stream, device_param->kernel_params_tm, NULL) == -1) return -1;
  }

  if (device_param->is_hip == true)
  {
    hipFunction_t hip_function = device_param->hip_function[HC_DEV_KERN_TM];

    if (hc_hipLaunchKernel (hashcat_ctx, hip_function, num_elements / kernel_threads, 1, 1, kernel_threads, 1, 1, 0, device_param->hip_stream, device_param->kernel_params_tm, NULL) == -1) return -1;
  }

  #if defined (__APPLE__)
  if (device_param->is_metal == true)
  {
    const size_t global_work_size[3] = { num_elements,    1, 1 };
    const size_t local_work_size[3]  = { kernel_threads,  1, 1 };

    id metal_command_encoder = NULL;
    id metal_command_buffer  = NULL;
    id metal_pipeline        = device_param->metal_pipeline[HC_DEV_KERN_TM];

    if (hc_mtlEncodeComputeCommand_pre (hashcat_ctx, device_param, metal_pipeline, device_param->metal_command_queue, &metal_command_buffer, &metal_command_encoder) == -1) return -1;

    for (int i = 0; i < 2; i++)
    {
      if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, i, device_param->kernel_params_tm[i], NULL, 0) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);
    }

    double ms = 0;

    if (hc_mtlEncodeComputeCommand (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer, 1, global_work_size, local_work_size, &ms) == -1) return -1;
  }
  #endif // __APPLE__

  if (device_param->is_opencl == true)
  {
    cl_kernel cuda_kernel = device_param->opencl_kernel[HC_DEV_KERN_TM];

    const size_t global_work_size[3] = { num_elements,    1, 1 };
    const size_t local_work_size[3]  = { kernel_threads,  1, 1 };

    if (hc_clEnqueueNDRangeKernel (hashcat_ctx, device_param->opencl_command_queue, cuda_kernel, 1, NULL, global_work_size, local_work_size, 0, NULL, NULL) == -1) return -1;
  }

  return 0;
}

int run_kernel_amp (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u64 pws_cnt, const u64 num)
{
  device_param->kernel_params_amp_buf64[6] = num;
  device_param->kernel_params_amp_buf32[7] = (u32) pws_cnt;

  u64 num_elements = num;

  const u64 kernel_threads = device_param->kernel_wgs[HC_DEV_KERN_AMP];

  if (device_param->is_cuda == true)
  {
    num_elements = CEILDIV (num_elements, kernel_threads);

    CUfunction cuda_function = device_param->cuda_function[HC_DEV_KERN_AMP];

    if (hc_cuLaunchKernel (hashcat_ctx, cuda_function, num_elements, 1, 1, kernel_threads, 1, 1, 0, device_param->cuda_stream, device_param->kernel_params_amp, NULL) == -1) return -1;
  }

  if (device_param->is_hip == true)
  {
    num_elements = CEILDIV (num_elements, kernel_threads);

    hipFunction_t hip_function = device_param->hip_function[HC_DEV_KERN_AMP];

    if (hc_hipLaunchKernel (hashcat_ctx, hip_function, num_elements, 1, 1, kernel_threads, 1, 1, 0, device_param->hip_stream, device_param->kernel_params_amp, NULL) == -1) return -1;
  }

  #if defined (__APPLE__)
  if (device_param->is_metal == true)
  {
    num_elements = round_up_multiple_32 (num_elements, kernel_threads);

    const size_t global_work_size[3] = { num_elements,    1, 1 };
    const size_t local_work_size[3]  = { kernel_threads,  1, 1 };

    id metal_command_encoder = NULL;
    id metal_command_buffer  = NULL;
    id metal_pipeline        = device_param->metal_pipeline[HC_DEV_KERN_AMP];

    if (hc_mtlEncodeComputeCommand_pre (hashcat_ctx, device_param, metal_pipeline, device_param->metal_command_queue, &metal_command_buffer, &metal_command_encoder) == -1) return -1;

    // all buffers must be allocated
    for (int i = 0; i < 5; i++)
    {
      if (device_param->kernel_params_amp[i] == NULL)
      {
        if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, i, device_param->metal_fake_buf.buf_ptr, NULL, 0) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);
      }
      else
      {
        if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, i, device_param->kernel_params_amp[i], NULL, 0) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);
      }
    }

    if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, 5, NULL, device_param->kernel_params_amp[5], sizeof (u32)) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);
    if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, 6, NULL, device_param->kernel_params_amp[6], sizeof (u64)) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);
    if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, 7, NULL, device_param->kernel_params_amp[7], sizeof (u32)) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);

    double ms = 0;

    if (hc_mtlEncodeComputeCommand (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer, 1, global_work_size, local_work_size, &ms) == -1) return -1;
  }
  #endif // __APPLE__

  if (device_param->is_opencl == true)
  {
    num_elements = round_up_multiple_64 (num_elements, kernel_threads);

    cl_kernel opencl_kernel = device_param->opencl_kernel[HC_DEV_KERN_AMP];

    if (hc_clSetKernelArg (hashcat_ctx, opencl_kernel, 6, sizeof (cl_ulong), device_param->kernel_params_amp[6]) == -1) return -1;
    if (hc_clSetKernelArg (hashcat_ctx, opencl_kernel, 7, sizeof (cl_uint),  device_param->kernel_params_amp[7]) == -1) return -1;

    const size_t global_work_size[3] = { num_elements,    1, 1 };
    const size_t local_work_size[3]  = { kernel_threads,  1, 1 };

    if (hc_clEnqueueNDRangeKernel (hashcat_ctx, device_param->opencl_command_queue, opencl_kernel, 1, NULL, global_work_size, local_work_size, 0, NULL, NULL) == -1) return -1;
  }

  return 0;
}

int run_kernel_decompress (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u64 num)
{
  // Timed at the definition so that every call site is covered. What this measures is the enqueue and
  // nothing else: the launch below is asynchronous on every backend, so the kernel's own execution is
  // paid for at the next synchronising call and belongs to whatever stage makes it.

  hc_timer_t timer_decompress;

  pipe_mark (&timer_decompress);

  device_param->kernel_params_decompress_buf64[3] = num;

  u64 num_elements = num;

  const u64 kernel_threads = device_param->kernel_wgs[HC_DEV_KERN_DECOMPRESS];

  if (device_param->is_cuda == true)
  {
    num_elements = CEILDIV (num_elements, kernel_threads);

    CUfunction cuda_function = device_param->cuda_function[HC_DEV_KERN_DECOMPRESS];

    if (hc_cuLaunchKernel (hashcat_ctx, cuda_function, num_elements, 1, 1, kernel_threads, 1, 1, 0, device_param->cuda_stream, device_param->kernel_params_decompress, NULL) == -1) return -1;
  }

  if (device_param->is_hip == true)
  {
    num_elements = CEILDIV (num_elements, kernel_threads);

    hipFunction_t hip_function = device_param->hip_function[HC_DEV_KERN_DECOMPRESS];

    if (hc_hipLaunchKernel (hashcat_ctx, hip_function, num_elements, 1, 1, kernel_threads, 1, 1, 0, device_param->hip_stream, device_param->kernel_params_decompress, NULL) == -1) return -1;
  }

  #if defined (__APPLE__)
  if (device_param->is_metal == true)
  {
    num_elements = round_up_multiple_32 (num_elements, kernel_threads);

    const size_t global_work_size[3] = { num_elements,    1, 1 };
    const size_t local_work_size[3]  = { kernel_threads,  1, 1 };

    id metal_command_buffer  = NULL;
    id metal_command_encoder = NULL;

    if (hc_mtlEncodeComputeCommand_pre (hashcat_ctx, device_param, device_param->metal_pipeline[HC_DEV_KERN_DECOMPRESS], device_param->metal_command_queue, &metal_command_buffer, &metal_command_encoder) == -1) return -1;

    for (int i = 0; i < 3; i++)
    {
      if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, i, device_param->kernel_params_decompress[i], NULL, 0) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);
    }

    if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, 3, NULL, device_param->kernel_params_decompress[3], sizeof (u64)) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);

    double ms = 0;

    if (hc_mtlEncodeComputeCommand (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer, 1, global_work_size, local_work_size, &ms) == -1) return -1;
  }
  #endif // __APPLE__

  if (device_param->is_opencl == true)
  {
    num_elements = round_up_multiple_64 (num_elements, kernel_threads);

    cl_kernel opencl_kernel = device_param->opencl_kernel[HC_DEV_KERN_DECOMPRESS];

    const size_t global_work_size[3] = { num_elements,    1, 1 };
    const size_t local_work_size[3]  = { kernel_threads,  1, 1 };

    if (hc_clSetKernelArg (hashcat_ctx, opencl_kernel, 3, sizeof (cl_ulong), device_param->kernel_params_decompress[3]) == -1) return -1;

    if (hc_clEnqueueNDRangeKernel (hashcat_ctx, device_param->opencl_command_queue, opencl_kernel, 1, NULL, global_work_size, local_work_size, 0, NULL, NULL) == -1) return -1;
  }

  pipe_acc (device_param, PIPE_DECOMP, &timer_decompress);

  return 0;
}

// hcwl: launch the front-coded container decode kernel. num = staged block count (one thread per
// block). Reuses kernel_params_decompress (same pws_idx / pws_comp / pws_buf as gpu_decompress) and
// adds two scalars: the device's emit window [emit_lo, emit_lo + emit_cnt) inside the staged blocks.

int run_kernel_decompress_fc (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u64 num)
{
  hc_timer_t timer_decompress;

  pipe_mark (&timer_decompress);

  device_param->kernel_params_decompress_buf64[3] = num;                        // gid_max = block count
  device_param->kernel_params_decompress_buf64[4] = device_param->hcwl_emit_lo;
  device_param->kernel_params_decompress_buf64[5] = device_param->hcwl_emit_cnt;
  device_param->kernel_params_decompress_buf64[6] = device_param->hcwl_comp_bytes;
  device_param->kernel_params_decompress_buf64[7] = hashcat_ctx->hashconfig->pw_max;   // reject over-long words like the host feed

  device_param->kernel_params_decompress[4] = &device_param->kernel_params_decompress_buf64[4];
  device_param->kernel_params_decompress[5] = &device_param->kernel_params_decompress_buf64[5];
  device_param->kernel_params_decompress[6] = &device_param->kernel_params_decompress_buf64[6];
  device_param->kernel_params_decompress[7] = &device_param->kernel_params_decompress_buf64[7];

  // The coalesced kernel runs one warp (32 lanes) per 32 blocks, so its workgroup is fixed at 32; the
  // strided kernel is one thread per block at the autotuned width.

  const int kern_slot = (device_param->hcwl_coalesced == true) ? HC_DEV_KERN_DECOMPRESS_FC_CO : HC_DEV_KERN_DECOMPRESS_FC;

  u64 num_elements = num;

  u64 kernel_threads = (device_param->hcwl_coalesced == true) ? 32 : device_param->kernel_wgs[HC_DEV_KERN_DECOMPRESS_FC];

  if (kernel_threads == 0) kernel_threads = 32;

  if (device_param->is_cuda == true)
  {
    num_elements = CEILDIV (num_elements, kernel_threads);

    CUfunction cuda_function = device_param->cuda_function[kern_slot];

    if (hc_cuLaunchKernel (hashcat_ctx, cuda_function, num_elements, 1, 1, kernel_threads, 1, 1, 0, device_param->cuda_stream, device_param->kernel_params_decompress, NULL) == -1) return -1;
  }

  if (device_param->is_hip == true)
  {
    num_elements = CEILDIV (num_elements, kernel_threads);

    hipFunction_t hip_function = device_param->hip_function[kern_slot];

    if (hc_hipLaunchKernel (hashcat_ctx, hip_function, num_elements, 1, 1, kernel_threads, 1, 1, 0, device_param->hip_stream, device_param->kernel_params_decompress, NULL) == -1) return -1;
  }

  #if defined (__APPLE__)
  if (device_param->is_metal == true)
  {
    num_elements = round_up_multiple_32 (num_elements, kernel_threads);

    const size_t global_work_size[3] = { num_elements,    1, 1 };
    const size_t local_work_size[3]  = { kernel_threads,  1, 1 };

    id metal_command_buffer  = NULL;
    id metal_command_encoder = NULL;

    if (hc_mtlEncodeComputeCommand_pre (hashcat_ctx, device_param, device_param->metal_pipeline[kern_slot], device_param->metal_command_queue, &metal_command_buffer, &metal_command_encoder) == -1) return -1;

    for (int i = 0; i < 3; i++)
    {
      if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, i, device_param->kernel_params_decompress[i], NULL, 0) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);
    }

    if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, 3, NULL, device_param->kernel_params_decompress[3], sizeof (u64)) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);
    if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, 4, NULL, device_param->kernel_params_decompress[4], sizeof (u64)) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);
    if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, 5, NULL, device_param->kernel_params_decompress[5], sizeof (u64)) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);
    if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, 6, NULL, device_param->kernel_params_decompress[6], sizeof (u64)) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);
    if (hc_mtlSetCommandEncoderArg (hashcat_ctx, device_param, metal_command_encoder, 0, 7, NULL, device_param->kernel_params_decompress[7], sizeof (u64)) == -1) return hc_mtlEncodeComputeCommand_abort (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer);

    double ms = 0;

    if (hc_mtlEncodeComputeCommand (hashcat_ctx, device_param, metal_command_encoder, metal_command_buffer, 1, global_work_size, local_work_size, &ms) == -1) return -1;
  }
  #endif // __APPLE__

  if (device_param->is_opencl == true)
  {
    num_elements = round_up_multiple_64 (num_elements, kernel_threads);

    cl_kernel opencl_kernel = device_param->opencl_kernel[kern_slot];

    const size_t global_work_size[3] = { num_elements,    1, 1 };
    const size_t local_work_size[3]  = { kernel_threads,  1, 1 };

    if (hc_clSetKernelArg (hashcat_ctx, opencl_kernel, 3, sizeof (cl_ulong), device_param->kernel_params_decompress[3]) == -1) return -1;
    if (hc_clSetKernelArg (hashcat_ctx, opencl_kernel, 4, sizeof (cl_ulong), device_param->kernel_params_decompress[4]) == -1) return -1;
    if (hc_clSetKernelArg (hashcat_ctx, opencl_kernel, 5, sizeof (cl_ulong), device_param->kernel_params_decompress[5]) == -1) return -1;
    if (hc_clSetKernelArg (hashcat_ctx, opencl_kernel, 6, sizeof (cl_ulong), device_param->kernel_params_decompress[6]) == -1) return -1;
    if (hc_clSetKernelArg (hashcat_ctx, opencl_kernel, 7, sizeof (cl_ulong), device_param->kernel_params_decompress[7]) == -1) return -1;

    if (hc_clEnqueueNDRangeKernel (hashcat_ctx, device_param->opencl_command_queue, opencl_kernel, 1, NULL, global_work_size, local_work_size, 0, NULL, NULL) == -1) return -1;
  }

  pipe_acc (device_param, PIPE_DECOMP, &timer_decompress);

  return 0;
}

// How many work items the launch of a given run of base words asks for. The plan above is a prefix, so
// this is a subtraction rather than a multiplication, which is the whole difference: the work item
// count and the base word count are no longer proportional and only one of them means anything to the
// buffers the launch reads.

// Whether this launch has a layout at all. It has one whenever the cells it reads were laid out by the
// same host pass that copied them up, which is every launch of a real batch. It has none for the
// self-test, which runs the kernel before any cell exists and reads a buffer that is still zeroed, and
// a zeroed cell carries a layout that says every cell starts at work item zero. So that case says so,
// and the kernel divides its own id by this instead of searching, which is what the device engine did
// before it laid anything out.

static u64 pcfg_launch_stride (const hc_device_param_t *device_param, const u64 num_base)
{
  if (device_param->pcfg_cells_buf == NULL)          return PCFG_DEV_LANES;
  if (device_param->pcfg_lane_cnt < num_base)        return PCFG_DEV_LANES;

  return 0;
}

static u64 pcfg_launch_items (const hc_device_param_t *device_param, const u64 num_base)
{
  const pcfg_cell_t *cells = device_param->pcfg_cells_buf;

  const u64 cnt = device_param->pcfg_lane_cnt;

  if (cells == NULL) return num_base * PCFG_DEV_LANES;
  if (cnt == 0)      return num_base * PCFG_DEV_LANES;

  if (num_base >= cnt) return device_param->pcfg_lane_total * PCFG_DEV_WARP;

  return (u64) cells[num_base].wave_base * PCFG_DEV_WARP;
}

// Cells for the autotuner to probe with.
//
// A cell hashcat has not filled in yet is all zeroes, and the kernel reads a zero rectangle as one
// candidate. So an autotune probe walks one candidate per base word where a real launch walks
// thousands: it finishes almost instantly, the search maxes the accel out and stops there, and every
// launch afterwards is as long as the device expansion happens to make it. Measured on an RX 7900 XTX,
// example.dict at kbits 18 and at kbits 27 both came out at accel 1024, with launches of 80 ms and
// 1228 ms against a target near ninety, and the device rate was the same 22 GH/s in both.
//
// The feed already knows what one base word is worth, so the probe is given cells of that rectangle
// and the search measures the work rather than the base word count.
//
// One slot of one byte. What has to be right is how many candidates a work item walks and that it
// reads the pool while it does; the exact byte count a real cell rewrites is a smaller term and the
// host has no cheap way to know it. The radix is held inside the pool so every read the probe makes is
// a read a real cell could have made.

int pcfg_seed_cells (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param)
{
  const generic_ctx_t *generic_ctx = &hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE];

  if (device_param->pcfg_cells_buf == NULL) return 0;

  // The cell the feed handed over, which is one it really emitted.
  //
  // It used to be assembled here out of two averages and a raw pool offset of 4, and that had to be
  // right about the pool's layout, about how wide a slot is and about how many candidates a work item
  // walks. It was not: one dropped line made every probe one candidate a work item where a real launch
  // walks thousands, the accel search landed five to seven times too high, and nothing failed. A cell
  // the feed emitted cannot be wrong about any of those, and with per entry offsets it is also the
  // only way to point a slot at a bucket that exists, because a raw byte offset is then an index into
  // a table it is not in.

  pcfg_cell_t cell = generic_ctx->dev_probe;

  u64 rect = (cell.rect > 0) ? cell.rect : 1;

  if (rect > generic_ctx->dev_il_cnt) rect = generic_ctx->dev_il_cnt;

  // The probe is the widest cell the feed found while sampling, and a launch whose every work item
  // carries that word is a launch that never happens. A real one takes a batch of base words whose
  // rectangles average dev_avg, so that is the size worth measuring. Sizing for the widest made a
  // large table refuse to autotune at all: the probe alone passed the watchdog budget, and the run
  // was then refused for a runtime no real launch would have had.

  if ((generic_ctx->dev_avg > 0) && (rect > generic_ctx->dev_avg)) rect = generic_ctx->dev_avg;

  cell.rect = (u32) rect;

  // and how many of the rectangle one work item walks. Without it the probe measures one candidate a
  // work item where a real launch walks thousands, which is the whole thing this function exists to
  // stop, and the accel search then tunes a geometry that never runs.
  //
  // A probe cell carries no wave map, so the launch that reads it takes the fixed stride the device engine
  // used before there was a layout at all, and this is that stride's share. See pcfg_launch_stride ().

  cell.blk = (u32) ((rect + PCFG_DEV_LANES - 1) / PCFG_DEV_LANES);

  if (cell.blk == 0) cell.blk = 1;

  const u64 cells_cnt = device_param->size_pcfg_cells / sizeof (pcfg_cell_t);

  for (u64 i = 0; i < cells_cnt; i++) device_param->pcfg_cells_buf[i] = cell;

  const u64 size = cells_cnt * sizeof (pcfg_cell_t);

  if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_PCFG_CELLS], 0, device_param->pcfg_cells_buf, size) == -1) return -1;

  return 0;
}

// Asked once for the device: per slot would read the free memory after the first slot took its share.
//
// And never more than an eighth of what is free, which is a chosen bound rather than a derived one: it
// is there to stop a machine that needs the memory back from losing a share it will miss.

static bool pcfg_cells_may_pin (hashcat_ctx_t *hashcat_ctx, const hc_device_param_t *device_param, const u64 want_pinned)
{
  if (device_param->device_host_unified_memory != 0) return false;

  // The HIP pair is optional, so a runtime without it is refused here rather than one allocation at a time.

  if (device_param->is_hip == true)
  {
    const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;
    const HIP_PTR       *hip         = backend_ctx->hip;

    if (hip->hipHostMalloc == NULL) return false;
    if (hip->hipHostFree   == NULL) return false;
  }

  u64 free_host_now = 0;

  if (get_free_memory (&free_host_now) == false) return false;

  if (want_pinned > (free_host_now / 8)) return false;

  return true;
}

// Leaves the pointer NULL where it cannot, which the caller answers with hcmalloc (). pws_comp and
// pws_idx are left alone: rebuild_pws_compressed_append () replaces them behind this function's back.

static void pcfg_cells_pin (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, pw_batch_t *slot, const u64 size_cells)
{
  void *pinned = NULL;

  if (device_param->is_cuda == true)
  {
    if (hc_cuMemAllocHost (hashcat_ctx, &pinned, size_cells) == -1) return;

    slot->pcfg_cells        = (pcfg_cell_t *) pinned;
    slot->pcfg_cells_pinned = true;

    return;
  }

  if (device_param->is_hip == true)
  {
    if (hc_hipHostMalloc (hashcat_ctx, &pinned, size_cells) == -1) return;

    slot->pcfg_cells        = (pcfg_cell_t *) pinned;
    slot->pcfg_cells_pinned = true;

    return;
  }

  if (device_param->is_opencl == true)
  {
    // OpenCL page locks nothing on request, so this is host memory of the runtime's choosing, mapped
    // once. Mapped for reading too: pcfg_order_batch () sorts in place and write only may be combined.

    cl_mem mem = NULL;

    if (hc_clCreateBuffer (hashcat_ctx, device_param->opencl_context, CL_MEM_READ_ONLY | CL_MEM_ALLOC_HOST_PTR, size_cells, NULL, &mem) == -1) return;

    void *mapped = NULL;

    if (hc_clEnqueueMapBuffer (hashcat_ctx, device_param->opencl_command_queue, mem, CL_TRUE, CL_MAP_READ | CL_MAP_WRITE, 0, size_cells, 0, NULL, NULL, &mapped) == -1)
    {
      hc_clReleaseMemObject (hashcat_ctx, mem);

      return;
    }

    slot->pcfg_cells        = (pcfg_cell_t *) mapped;
    slot->pcfg_cells_pinned = true;
    slot->pcfg_cells_clmem  = (void *) mem;

    return;
  }

  // No Metal arm: the memory Metal covers is the host's, so the caller's test has already refused it.
}

// The caller is what has made the device's context current, which the CUDA call needs.

static void pcfg_cells_unpin_slot (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, pw_batch_t *slot)
{
  if (slot->pcfg_cells_pinned == false) return;

  if (device_param->is_cuda == true)
  {
    hc_cuMemFreeHost (hashcat_ctx, slot->pcfg_cells);
  }
  else if (device_param->is_hip == true)
  {
    hc_hipHostFree (hashcat_ctx, slot->pcfg_cells);
  }
  else if (device_param->is_opencl == true)
  {
    hc_clEnqueueUnmapMemObject (hashcat_ctx, device_param->opencl_command_queue, (cl_mem) slot->pcfg_cells_clmem, slot->pcfg_cells, 0, NULL, NULL);
    hc_clReleaseMemObject      (hashcat_ctx, (cl_mem) slot->pcfg_cells_clmem);
  }

  slot->pcfg_cells        = NULL;
  slot->pcfg_cells_pinned = false;
  slot->pcfg_cells_clmem  = NULL;
  slot->pcfg_cells_size   = 0;
}

static void pcfg_cells_unpin (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param)
{
  for (int slot_pos = 0; slot_pos < PW_PIPE_SLOTS; slot_pos++)
  {
    pcfg_cells_unpin_slot (hashcat_ctx, device_param, &device_param->pws_slot[slot_pos]);
  }
}

// FCWL fusion: run the fused decode-and-hash recipe kernel for one salt of the current .hcwl batch. The
// compressed stream and block directory were uploaded to PWS_COMP_BUF / PWS_IDX once by run_copy (); the
// salt loop in run_cracker_loop () already placed this salt's salt_pos_host, digests_cnt,
// digests_offset_host and the innerloop's il_cnt into kernel_param, and bitmap_mask was set at session
// setup. Only the launch's own fields are set here, the two dedicated container arguments are bound, and
// m04000_fcwl is launched over the staged blocks. check_cracked () runs in the caller, as it does after
// an ordinary kernel. CUDA and HIP only for now; other backends keep the device decode path.
int run_fcwl_fused (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u64 pws_pos)
{
  device_param->kernel_param.pws_pos         = pws_pos;
  device_param->kernel_param.gid_max         = device_param->hcwl_nblocks;
  device_param->kernel_param.hcwl_emit_lo    = device_param->hcwl_emit_lo;
  device_param->kernel_param.hcwl_emit_cnt   = device_param->hcwl_emit_cnt;
  device_param->kernel_param.hcwl_comp_bytes = device_param->hcwl_comp_bytes;

  // The fused recipe kernel's two dedicated trailing arguments (KERN_ATTR_FCWL): fcwl_stream (the
  // compressed byte stream) and fcwl_dir (the pw_idx_t block directory). Every other slot is the
  // standard argument set bound once at session setup, so only these two are set per launch.

  device_param->kernel_params[25] = hc_dev_kern_arg (device_param, HC_DEV_BUF_PWS_COMP_BUF);
  device_param->kernel_params[26] = hc_dev_kern_arg (device_param, HC_DEV_BUF_PWS_IDX);

  if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_KERNEL_PARAM], 0, &device_param->kernel_param, device_param->size_kernel_params) == -1) return -1;

  // CUDA and HIP take num_elements as the grid (the block count); OpenCL takes it as the total work-item
  // count rounded up to the workgroup. The kernel's block >= GID_CNT guard covers the rounded-up tail.
  // Metal is intentionally absent: the registration gate below excludes it, so it never reaches here --
  // add a Metal block (mirroring run_kernel ()) alongside the gate when Metal fusion is verified.

  const u64 kernel_threads = 64;
  const u64 num            = device_param->hcwl_nblocks;

  if (device_param->is_cuda == true)
  {
    const u64 num_elements = CEILDIV (num, kernel_threads);

    CUfunction cuda_function = device_param->cuda_function[HC_DEV_KERN_FCWL];

    if (hc_cuLaunchKernel (hashcat_ctx, cuda_function, num_elements, 1, 1, kernel_threads, 1, 1, 0, device_param->cuda_stream, device_param->kernel_params, NULL) == -1) return -1;

    if (hc_cuStreamSynchronize (hashcat_ctx, device_param->cuda_stream) == -1) return -1;
  }

  if (device_param->is_hip == true)
  {
    const u64 num_elements = CEILDIV (num, kernel_threads);

    hipFunction_t hip_function = device_param->hip_function[HC_DEV_KERN_FCWL];

    if (hc_hipLaunchKernel (hashcat_ctx, hip_function, num_elements, 1, 1, kernel_threads, 1, 1, 0, device_param->hip_stream, device_param->kernel_params, NULL) == -1) return -1;

    if (hc_hipStreamSynchronize (hashcat_ctx, device_param->hip_stream) == -1) return -1;
  }

  if (device_param->is_opencl == true)
  {
    const u64 num_elements = round_up_multiple_64 (num, kernel_threads);

    const size_t global_work_size[3] = { num_elements,   1, 1 };
    const size_t local_work_size[3]  = { kernel_threads, 1, 1 };

    cl_kernel opencl_kernel = device_param->opencl_kernel[HC_DEV_KERN_FCWL];

    // Every argument is a buffer (the scalars travel in the KERNEL_PARAM struct copied up above), so all
    // 27 slots bind as cl_mem, the same way run_kernel () hands the main kernel's argument list over.

    for (u32 i = 0; i <= 26; i++)
    {
      if (hc_clSetKernelArg (hashcat_ctx, opencl_kernel, i, sizeof (cl_mem), device_param->kernel_params[i]) == -1) return -1;
    }

    if (hc_clEnqueueNDRangeKernel (hashcat_ctx, device_param->opencl_command_queue, opencl_kernel, 1, NULL, global_work_size, local_work_size, 0, NULL, NULL) == -1) return -1;

    if (hc_clFinish (hashcat_ctx, device_param->opencl_command_queue) == -1) return -1;
  }

  return 0;
}

int run_copy (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u64 pws_cnt)
{
  combinator_ctx_t     *combinator_ctx      = hashcat_ctx->combinator_ctx;
  hashconfig_t         *hashconfig          = hashcat_ctx->hashconfig;
  user_options_t       *user_options        = hashcat_ctx->user_options;
  user_options_extra_t *user_options_extra  = hashcat_ctx->user_options_extra;

  // init speed timer

  #if defined (_WIN)
  if (device_param->timer_speed.QuadPart == 0)
  {
    hc_timer_set (&device_param->timer_speed);
  }
  #else
  if (device_param->timer_speed.tv_sec == 0)
  {
    hc_timer_set (&device_param->timer_speed);
  }
  #endif

  // Cluster equal length candidates, for modes whose kernel cost follows the length of the candidate:
  // a wave otherwise runs at the speed of its longest word. Which modes benefit is declared by the
  // module through module_length_sort (), so a private plugin can opt in without touching this file.
  //
  // The sort renumbers the work items, so pws_sort_cnt is cleared for a launch that does not sort and
  // gidvid_to_feed_pos () is an identity for it.

  device_param->pws_sort_cnt = 0;

  if (length_sort_enabled (hashcat_ctx) == true)
  {
    hc_timer_t timer_sort;

    pipe_mark (&timer_sort);

    sort_pws_idx_by_len (device_param, pws_cnt);

    pipe_acc (device_param, PIPE_SORT, &timer_sort);
  }

  // The cells go up with the base words they belong to. There is one per base word and the two arrays
  // are filled in step, so the same count covers both.

  if (user_options_extra->attack_kern == ATTACK_KERN_PCFG)
  {
    // The layout was built with the batch, on the producer thread. See pcfg_plan_cell () in dispatch.c.

    hc_timer_t timer_cells;

    pipe_mark (&timer_cells);

    const u64 size  = pws_cnt * sizeof (pcfg_cell_t);
    const u64 wsize = device_param->pcfg_lane_total * sizeof (u32);

    if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_PCFG_CELLS], 0, device_param->pcfg_cells_buf, size) == -1) return -1;
    if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_PCFG_WMAP],  0, device_param->pcfg_wmap_buf,  wsize) == -1) return -1;

    pipe_acc (device_param, PIPE_CELLS, &timer_cells);
  }

  if (user_options->slow_candidates == true)
  {
    if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_PWS_IDX], 0, device_param->pws_idx, pws_cnt * sizeof (pw_idx_t)) == -1) return -1;

    const pw_idx_t *pw_idx = device_param->pws_idx + pws_cnt;

    const u32 off = pw_idx->off;

    if (off)
    {
      if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_PWS_COMP_BUF], 0, device_param->pws_comp, off * sizeof (u32)) == -1) return -1;
    }

    if (run_kernel_decompress (hashcat_ctx, device_param, pws_cnt) == -1) return -1;
  }
  else
  {
    // The device engine takes its base words exactly as the straight kernel does. What it does with them
    // afterwards is the only difference, and that happens on the device.

    if ((user_options_extra->attack_kern == ATTACK_KERN_STRAIGHT) || (user_options_extra->attack_kern == ATTACK_KERN_PCFG))
    {
      hc_timer_t timer_pwsio;

      pipe_mark (&timer_pwsio);

      if (device_param->hcwl_active == true)
      {
        // hcwl bulk delivery: pws_idx holds hcwl_nblocks block descriptors and pws_comp holds the
        // compressed front-coded block stream. gpu_decompress_fc decodes them into pw_t, emitting only
        // this device's assigned word window, and the normal run_cracker path hashes the result.

        if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_PWS_IDX], 0, device_param->pws_idx, device_param->hcwl_nblocks * sizeof (pw_idx_t)) == -1) return -1;

        if (device_param->hcwl_comp_bytes)
        {
          if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_PWS_COMP_BUF], 0, device_param->pws_comp, device_param->hcwl_comp_bytes) == -1) return -1;
        }

        pipe_acc (device_param, PIPE_PWSIO, &timer_pwsio);

        // Fusion decodes and hashes in the recipe kernel (choose_kernel -> run_fcwl_fused), so the
        // decode-to-pw_t kernel is skipped here; only the container upload above is needed.

        if (device_param->hcwl_fused == false)
        {
          if (run_kernel_decompress_fc (hashcat_ctx, device_param, device_param->hcwl_nblocks) == -1) return -1;
        }
      }
      else
      {
        if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_PWS_IDX], 0, device_param->pws_idx, pws_cnt * sizeof (pw_idx_t)) == -1) return -1;

        const pw_idx_t *pw_idx = device_param->pws_idx + pws_cnt;

        const u32 off = pw_idx->off;

        if (off)
        {
          if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_PWS_COMP_BUF], 0, device_param->pws_comp, off * sizeof (u32)) == -1) return -1;
        }

        pipe_acc (device_param, PIPE_PWSIO, &timer_pwsio);

        if (run_kernel_decompress (hashcat_ctx, device_param, pws_cnt) == -1) return -1;
      }
    }
    else if (user_options_extra->attack_kern == ATTACK_KERN_COMBI)
    {
      if (hashconfig->opti_type & OPTI_TYPE_OPTIMIZED_KERNEL)
      {
        if (user_options->attack_mode == ATTACK_MODE_HYBRID)
        {
          // An optimized kernel is handed a candidate that already carries its padding byte, and the
          // byte belongs to whichever of the five pieces ends the candidate. Two arrangements end on
          // the base word. One is nothing behind the last word and no ?q, which is what -a 7 builds.
          // The other is the whole amplifier in front of the base word, which is what two wordlists
          // build when the bigger one was made the base. hybrid_combs_fill () carries the byte in
          // every other shape.

          const mask_ctx_t *mask_ctx = hashcat_ctx->mask_ctx;

          const u32 post_len = mask_ctx->css_cnt - mask_ctx->pre_len - mask_ctx->mid_len;

          const bool amp_in_front = (combinator_ctx->combs_mode == COMBINATOR_MODE_BASE_RIGHT);

          const bool base_ends_candidate = (amp_in_front == true) || ((post_len == 0) && (mask_ctx->has_q == false));

          if (base_ends_candidate == true)
          {
            if (hashconfig->opts_type & OPTS_TYPE_PT_ADD01)
            {
              rebuild_pws_compressed_append (device_param, pws_cnt, 0x01);
            }
            else if (hashconfig->opts_type & OPTS_TYPE_PT_ADD06)
            {
              rebuild_pws_compressed_append (device_param, pws_cnt, 0x06);
            }
            else if (hashconfig->opts_type & OPTS_TYPE_PT_ADD80)
            {
              rebuild_pws_compressed_append (device_param, pws_cnt, 0x80);
            }
          }
        }

        if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_PWS_IDX], 0, device_param->pws_idx, pws_cnt * sizeof (pw_idx_t)) == -1) return -1;

        const pw_idx_t *pw_idx = device_param->pws_idx + pws_cnt;

        const u32 off = pw_idx->off;

        if (off)
        {
          if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_PWS_COMP_BUF], 0, device_param->pws_comp, off * sizeof (u32)) == -1) return -1;
        }

        if (run_kernel_decompress (hashcat_ctx, device_param, pws_cnt) == -1) return -1;
      }
      else
      {
        // The base words are the mask, so the mask processor writes them straight into pws on the
        // device and there is nothing for the host to upload. That is -a 7 under a pure kernel, and
        // -a 12 under a pure kernel whenever its mask ends in ?w.

        if (user_options_extra->base_source == BASE_SOURCE_MASK)
        {
          device_param->kernel_params_mp_buf64[3] = u128_lo (device_param->words_off);
          device_param->kernel_params_mp_buf64[9] = u128_hi (device_param->words_off);

          if (run_kernel_mp (hashcat_ctx, device_param, KERN_RUN_MP, pws_cnt) == -1) return -1;
        }
        else if (user_options->attack_mode == ATTACK_MODE_HYBRID)
        {
          if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_PWS_IDX], 0, device_param->pws_idx, pws_cnt * sizeof (pw_idx_t)) == -1) return -1;

          const pw_idx_t *pw_idx = device_param->pws_idx + pws_cnt;

          const u32 off = pw_idx->off;

          if (off)
          {
            if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_PWS_COMP_BUF], 0, device_param->pws_comp, off * sizeof (u32)) == -1) return -1;
          }

          if (run_kernel_decompress (hashcat_ctx, device_param, pws_cnt) == -1) return -1;
        }
      }
    }
    else if (user_options_extra->attack_kern == ATTACK_KERN_BF)
    {
      device_param->kernel_params_mp_l_buf64[ 3] = u128_lo (device_param->words_off);
      device_param->kernel_params_mp_l_buf64[10] = u128_hi (device_param->words_off);

      if (run_kernel_mp (hashcat_ctx, device_param, KERN_RUN_MP_L, pws_cnt) == -1) return -1;
    }
  }

  // The copies above are synchronous but the decompress kernel is not, so this is where its execution
  // is actually paid for. Timed on its own, because a wait is not a transfer and the two want different
  // fixes.

  hc_timer_t timer_sync;

  pipe_mark (&timer_sync);

  if (device_param->is_cuda == true)
  {
    if (hc_cuStreamSynchronize (hashcat_ctx, device_param->cuda_stream) == -1) return -1;
  }

  if (device_param->is_hip == true)
  {
    if (hc_hipStreamSynchronize (hashcat_ctx, device_param->hip_stream) == -1) return -1;
  }

  #if defined (__APPLE__)
  if (device_param->is_metal == true)
  {
    // what to do here?
  }
  #endif

  if (device_param->is_opencl == true)
  {
    if (hc_clFlush (hashcat_ctx, device_param->opencl_command_queue) == -1) return -1;
  }

  pipe_acc (device_param, PIPE_SYNC, &timer_sync);

  return 0;
}

// Fill combs_buf with the next slice of the amplifier dictionary, and report how many entries were
// filled, which is fewer than asked for once the file runs out.
//
// The words are read straight from the file rather than through the wordlist reader, because every base
// batch walks the amplifier from the start again and there is no offset to seek to.
//
// This existed twice, once for the optimized kernel and once for the pure one, and the only difference
// was that the pure copy had the PT_ADD80 block commented out. That block cannot fire there in any case:
// interface.c clears PT_ADD01, PT_ADD06 and PT_ADD80 whenever the optimized kernel is not in use. So the
// two really were the same reader and this is it.
//
// Note it truncates an over-length word where the wordlist reader rejects one. That difference is
// preserved here rather than settled, because settling it changes what a wordlist produces.

// Book the amplifier lines that filled no slot against one salt. -a 9 spreads them over every salt
// because there one base word belongs to one salt, so a missing amplifier word is missing from all of
// them.
//
// The count is passed in rather than booked one at a time, because the amplifier can be read once and
// shared by every salt. Whoever read it knows how many lines it dropped, and only the caller knows
// which salts that chunk is about to be tested against.

static void combs_buf_reject (hashcat_ctx_t *hashcat_ctx, const u32 salt_pos, const u64 pws_cnt, const u64 rejects)
{
  if (rejects == 0) return;

  // An association attack took a branch of its own here, booking its rejects against the first
  // pws_cnt salts of the list rather than its own. It could not run: rejects only becomes non-zero
  // in amp_prepare ()'s ATTACK_KERN_COMBI arm, and ATTACK_MODE_ASSOCIATION takes
  // ATTACK_KERN_STRAIGHT, so the count is always 0 here and the return above fires first.

  status_ctx_t *status_ctx = hashcat_ctx->status_ctx;

  status_ctx->words_progress_rejected[salt_pos] += pws_cnt * rejects;
}

// One chunk of the amplifier, out of the amplifier feed instance. -a 1's amplifier is a wordlist like
// any other, so it is read the way every other wordlist is read now, and the second reader that knew
// how to walk a file goes with it. A feed also says when it has run out, where fgetl could only be
// asked afterwards and was one read late.
//
// The count comes back through a pointer because the return value has to be able to say the feed
// failed. A short chunk is a normal answer and not a failure: the caller zero fills the rest and
// shortens the innerloop to match.
//
// The dropped lines come back the same way instead of being booked here. What this reads does not
// depend on the salt, so it can be read once and shared by every salt, and then only the caller knows
// how many salts the drop has to be booked against.

// What one base word is worth, to the progress and to the speed alike. Everywhere but the device engine
// that is the inner loop width, because every position of it is a candidate. The device engine's device
// stops at the carry out of its own cell instead of running the loop out, so the width is what it may
// reach and the mean rectangle is what it typically does. Counting the width reports work nobody did,
// by the ratio between the two, which is what drove the progress past 100% and the estimate to years.

static u64 progress_step (const hashcat_ctx_t *hashcat_ctx, const hc_device_param_t *device_param, const u64 pws_cnt, const u64 innerloop_left)
{
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  if (user_options_extra->attack_kern != ATTACK_KERN_PCFG) return pws_cnt * innerloop_left;

  // How many candidates the launch really covered.
  //
  // Every other attack mode has one inner loop width for the whole launch, so the work is the base
  // word count times that width. The device engine does not: each base word carries its own cell and a
  // cell stops at the carry out of its own rectangle, so the width is what it may reach and the
  // rectangle is what it does.
  //
  // Booking the average of those instead was eight times wrong on a utf-8 name grammar, in the
  // direction that makes the feature look bad. dev_avg is keyspace over units, 1044 there, and the
  // mean rectangle over the window a twenty five second run actually covers is 8593, because the
  // cheap cost levels the run starts in hold far wider cells than the tail of the keyspace does. The
  // user was shown 2.4 GH/s where the card was computing 19.3 GH/s of md5, and an estimate eight
  // times too long to match.
  //
  // The exact number is sitting in the cells the launch just used, so it is added up rather than
  // averaged. This is the same array and the same range the upload hands the device, so what is
  // counted is what was hashed. A cell hashcat has not filled in is one candidate, which is what the
  // kernel does with it.

  // And with the rules applied inside the engine, every one of those candidates is tried once per rule
  // of the chunk this launch was given, the same way the straight kernel's base words are.

  const u64 amp = (hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE].global_ctx.dev_rules == true) ? innerloop_left : 1;

  const pcfg_cell_t *cells = device_param->pcfg_cells_buf;

  if (cells == NULL) return pws_cnt * hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE].dev_avg * amp;

  u64 sum = 0;

  for (u64 i = 0; i < pws_cnt; i++)
  {
    const u32 rect = cells[i].rect;

    sum += (rect > 0) ? rect : 1;
  }

  const u64 total = sum * amp;

  return total;
}

static int combs_buf_fill (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u64 innerloop_left, const pw_transform_t *transform, u64 *filled, u64 *rejects)
{
  combinator_ctx_t *combinator_ctx = hashcat_ctx->combinator_ctx;
  hashconfig_t     *hashconfig     = hashcat_ctx->hashconfig;

  char *line_buf = device_param->scratch_buf;

  u64 i = 0;
  u64 r = 0;

  filled[0]  = 0;
  rejects[0] = 0;

  while (i < innerloop_left)
  {
    const int line_len_raw = generic_thread_next (hashcat_ctx, GENERIC_ROLE_AMP, device_param->device_id, (u8 *) line_buf, HCBUFSIZ_LARGE);

    // the amplifier has run out. What it produced is a complete chunk, just a short one

    if (line_len_raw == GENERIC_RC_EOF) break;

    if (line_len_raw == GENERIC_RC_ERROR) return -1;

    // A position the amplifier holds but has no word for. It costs an inner loop slot the same way a
    // word thrown away on its length does.

    if (line_len_raw == GENERIC_RC_SKIP)
    {
      r++;

      continue;
    }

    // A feed reports the true length of a word even when it only had room to write the first out_size
    // bytes of it, so one that does not fit has to be thrown away here rather than believed.

    if (line_len_raw > HCBUFSIZ_LARGE)
    {
      r++;

      continue;
    }

    // Everything that happens to an amplifier word, in the one order every producer uses. The rule is
    // -k, which is this side's, and it is inside the transform rather than spelled out here.

    const int line_len_t = pw_transform_apply (transform, (u8 *) line_buf, line_len_raw, HCBUFSIZ_LARGE);

    if (line_len_t < 0)
    {
      r++;

      continue;
    }

    // An amplifier word that will not fit is booked rather than truncated. It used to be cut down to
    // PW_MAX, which for an encoding change means cutting a utf-16 string in half: that is not a
    // shorter password, it is a different one.

    if (line_len_t > PW_MAX)
    {
      r++;

      continue;
    }

    size_t line_len = (size_t) line_len_t;

    char *line_buf_new = line_buf;

    u8 *ptr = (u8 *) device_param->combs_buf[i].i;

    memcpy (ptr, line_buf_new, line_len);

    memset (ptr + line_len, 0, PW_MAX - line_len);

    if (combinator_ctx->combs_mode == COMBINATOR_MODE_BASE_LEFT)
    {
      if (hashconfig->opts_type & OPTS_TYPE_PT_ADD80)
      {
        ptr[line_len] = 0x80;
      }

      if (hashconfig->opts_type & OPTS_TYPE_PT_ADD06)
      {
        ptr[line_len] = 0x06;
      }

      if (hashconfig->opts_type & OPTS_TYPE_PT_ADD01)
      {
        ptr[line_len] = 0x01;
      }
    }

    device_param->combs_buf[i].pw_len = (u32) line_len;

    i++;
  }

  filled[0]  = i;
  rejects[0] = r;

  return 0;
}

// -a 12 fills its amplifier from the host. The mask is produced whole and then cut at the markers,
// because sp_exec walks the keyspace index down as it goes and cannot be asked for the pieces one
// call at a time. Producing it whole is also what makes -a 12 with ?w at the front emit the same
// candidates in the same order as -a 6 does.
//
// One amplifier item is four pieces in a fixed order: the mask in front of the base word, the mask
// between the two words, the second word, and the mask behind the last word. Any of them may be
// empty, and with no ?q the middle two always are. The four arrive interleaved, so item i holds them
// at combs_buf[(i * COMBS_PIECE_CNT) + 0 .. 3].

static int hybrid_combs_fill (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u64 innerloop_pos, const u64 innerloop_left, const pw_transform_t *transform, u64 *filled, u64 *rejects)
{
  const hashconfig_t     *hashconfig     = hashcat_ctx->hashconfig;
  const combinator_ctx_t *combinator_ctx = hashcat_ctx->combinator_ctx;

  const mask_ctx_t *mask_ctx = hashcat_ctx->mask_ctx;

  // A mask that puts one piece behind the base word and nothing anywhere else is the layout every
  // other attack mode uses, so it gets one buffer per amplifier item instead of four. The piece is
  // either the mask or the second word, and which one it is decides where the bytes come from.
  //
  // A mask that is entirely in front of the base word is one buffer too, and it is the simpler of
  // the two: the whole mask goes in and nothing else does.

  const bool base_right = (combinator_ctx->combs_mode == COMBINATOR_MODE_BASE_RIGHT);

  const bool one_piece = (combinator_ctx->combs_mode != COMBINATOR_MODE_BASE_MIDDLE);

  const u32 piece_cnt = (one_piece == true) ? 1 : COMBS_PIECE_CNT;

  const u32 css_cnt  = mask_ctx->css_cnt;
  const u32 pre_len  = mask_ctx->pre_len;
  const u32 mid_len  = mask_ctx->mid_len;
  const u32 post_len = css_cnt - pre_len - mid_len;

  // The optimized kernels take the three mask piece lengths as numbers rather than reading them off
  // the buffers, because they are the same for every amplifier item and a scalar shift is cheaper
  // than a per item one. A mask file hands over one mask at a time, so they are set here rather than
  // once at session start.

  device_param->kernel_param.pre_len  = pre_len;
  device_param->kernel_param.mid_len  = mid_len;
  device_param->kernel_param.post_len = post_len;
  device_param->kernel_param.has_q    = (mask_ctx->has_q == true) ? 1 : 0;

  // An optimized kernel never appends its own padding byte. The byte arrives already sitting in
  // whichever piece ends the candidate, so with five pieces the position is a rule rather than a
  // constant: the piece behind the last word if there is one, else the second word, else nothing
  // follows the base word and run_copy () puts the byte on the base word the way -a 7 does.
  //
  // Writing it at [pw_len] is invisible to a pure kernel and to hybrid_assemble (), which both read
  // pw_len bytes and no more, so the fill does it without asking which kernels are in play.

  u8 pad_chr = 0;

  if (hashconfig->opts_type & OPTS_TYPE_PT_ADD01)      pad_chr = 0x01;
  else if (hashconfig->opts_type & OPTS_TYPE_PT_ADD06) pad_chr = 0x06;
  else if (hashconfig->opts_type & OPTS_TYPE_PT_ADD80) pad_chr = 0x80;

  const bool pad_on_post = (pad_chr != 0) && (post_len > 0) && (post_len < PW_MAX);
  const bool pad_on_word = (pad_chr != 0) && (post_len == 0) && (mask_ctx->has_q == true);

  // An amplifier position covers a mask value and, when the mask has a ?q, a word from the second
  // wordlist as well. The word index runs fastest, so a chunk of amplifier items is a run of
  // consecutive words and the feed is read forward rather than seeked for every one of them.

  u64 words_cnt = 0;

  if (mask_ctx->has_q == true)
  {
    words_cnt = generic_ctx_keyspace_u64 (hashcat_ctx, GENERIC_ROLE_AMP);

    if (generic_thread_seek (hashcat_ctx, GENERIC_ROLE_AMP, device_param->device_id, innerloop_pos % words_cnt) != 0) return -1;
  }

  // How much room the second word has. It is the same for every item in the chunk, because the mask
  // pieces around it are the same for every item. With one buffer the word shares it with both mask
  // pieces, with four it has a buffer to itself.

  const u32 word_room = (one_piece == true) ? (PW_MAX - mid_len - post_len) : PW_MAX;

  memset (device_param->combs_buf, 0, innerloop_left * piece_cnt * sizeof (pw_t));

  // The mask value only steps on when the word index wraps, so a chunk that is shorter than the
  // second wordlist runs sp_exec once rather than once per item.

  char mask_buf[256];

  u64 mask_pos_prev = (u64) -1;

  // n walks the amplifier positions the chunk was asked for and i walks the items it fills. They are
  // the same number until a word is rejected, and from there on the words that were accepted move up.
  // Exactly one word is read per position either way, so the two stay in step with the feed.

  u64 i = 0;
  u64 r = 0;

  for (u64 n = 0; n < innerloop_left; n++)
  {
    const u64 off = innerloop_pos + n;

    u64 mask_pos = off;

    if (mask_ctx->has_q == true) mask_pos = off / words_cnt;

    if (mask_pos != mask_pos_prev)
    {
      sp_exec (mask_pos, mask_buf, mask_ctx->root_css_buf, mask_ctx->markov_css_buf, 0, css_cnt);

      mask_pos_prev = mask_pos;
    }

    // The second word is read and judged before any of it reaches the amplifier, because a word that
    // cannot be used takes no item at all and the item it would have taken goes to the next word that
    // can. Reading it into the scratch buffer rather than into the item is what gives the transform
    // room to make it longer before it makes it shorter.

    char *line_buf = device_param->scratch_buf;

    u32 word_len = 0;

    if (mask_ctx->has_q == true)
    {
      int line_len = generic_thread_next (hashcat_ctx, GENERIC_ROLE_AMP, device_param->device_id, (u8 *) line_buf, HCBUFSIZ_LARGE);

      // The word index wraps back to the start of the second wordlist as the mask value steps on, and
      // the wrap is where the feed reports that it has run out.

      if (line_len == GENERIC_RC_EOF)
      {
        if (generic_thread_seek (hashcat_ctx, GENERIC_ROLE_AMP, device_param->device_id, 0) != 0) return -1;

        line_len = generic_thread_next (hashcat_ctx, GENERIC_ROLE_AMP, device_param->device_id, (u8 *) line_buf, HCBUFSIZ_LARGE);
      }

      // An error, or an end of file that a rewind did not clear, which is a second wordlist that has
      // gone empty underneath the run.

      if (line_len < 0) return -1;

      // A feed reports the true length of a word even when it only had room to write the first bytes
      // of it, so one that does not fit has to be thrown away here rather than believed.

      if (line_len > HCBUFSIZ_LARGE)
      {
        r++;

        continue;
      }

      // Everything that happens to an amplifier word, in the one order every producer uses. The rule
      // is -k, which is this side's, and it is inside the transform rather than spelled out here.

      const int line_len_t = pw_transform_apply (transform, (u8 *) line_buf, line_len, HCBUFSIZ_LARGE);

      if (line_len_t < 0)
      {
        r++;

        continue;
      }

      // A second word that does not fit beside the mask is booked rather than cut down. What is left
      // of a word cut in half is not a shorter password, it is a different one.

      if ((u32) line_len_t > word_room)
      {
        r++;

        continue;
      }

      word_len = (u32) line_len_t;
    }

    // With one buffer per item everything behind the base word is written end to end into it, and the
    // second word goes into the gap the two mask pieces leave for it.

    pw_t *pre_ptr  = &device_param->combs_buf[(i * piece_cnt) + ((one_piece == true) ? 0 : COMBS_PIECE_PRE)];
    pw_t *mid_ptr  = &device_param->combs_buf[(i * piece_cnt) + ((one_piece == true) ? 0 : COMBS_PIECE_MID)];
    pw_t *word_ptr = &device_param->combs_buf[(i * piece_cnt) + ((one_piece == true) ? 0 : COMBS_PIECE_WORD)];
    pw_t *post_ptr = &device_param->combs_buf[(i * piece_cnt) + ((one_piece == true) ? 0 : COMBS_PIECE_POST)];

    // Everything in front of the base word is one buffer and there is nothing to lay out. What is in
    // it is the whole mask when the mask is what amplifies, and the amplifier word when two wordlists
    // swapped so that the bigger one became the base.
    //
    // The padding byte belongs to whatever ends the candidate, which is the base word either way, and
    // run_copy () has already put it there.

    if (base_right == true)
    {
      if (mask_ctx->has_q == true)
      {
        memcpy (pre_ptr->i, line_buf, word_len);

        pre_ptr->pw_len = word_len;
      }
      else
      {
        memcpy (pre_ptr->i, mask_buf, pre_len);

        pre_ptr->pw_len = pre_len;
      }

      i++;

      continue;
    }

    u8 *mid_at  = (u8 *) mid_ptr->i;
    u8 *word_at = (u8 *) word_ptr->i;
    u8 *post_at = (u8 *) post_ptr->i;

    if (one_piece == true)
    {
      mid_at  = (u8 *) mid_ptr->i;
      word_at = mid_at + mid_len;
      post_at = word_at;
    }

    memcpy (pre_ptr->i, mask_buf,           pre_len);
    memcpy (mid_at,     mask_buf + pre_len, mid_len);

    pre_ptr->pw_len = pre_len;
    mid_ptr->pw_len = mid_len;

    if (mask_ctx->has_q == true)
    {
      memcpy (word_at, line_buf, word_len);

      word_ptr->pw_len = (one_piece == true) ? (mid_len + word_len) : word_len;

      if (one_piece == true) post_at = word_at + word_len;
    }

    memcpy (post_at, mask_buf + pre_len + mid_len, post_len);

    if (one_piece == true)
    {
      // one buffer, so its length is everything behind the base word and the padding byte goes at the
      // end of all of it

      const u32 all_len = (u32) (post_at - (u8 *) mid_ptr->i) + post_len;

      mid_ptr->pw_len = all_len;

      if ((pad_chr != 0) && (all_len < PW_MAX)) ((u8 *) mid_ptr->i)[all_len] = pad_chr;

      i++;

      continue;
    }

    post_ptr->pw_len = post_len;

    if (pad_on_post == true) ((u8 *) post_ptr->i)[post_len] = pad_chr;

    if ((pad_on_word == true) && (mask_ctx->has_q == true))
    {
      if (word_ptr->pw_len < PW_MAX) ((u8 *) word_ptr->i)[word_ptr->pw_len] = pad_chr;
    }

    i++;
  }

  filled[0]  = i;
  rejects[0] = r;

  return 0;
}

// Everything that has to be on the device before a launch that is not the base words: the rule chunk,
// the combinator chunk, or the mask processor's output. None of it depends on the salt, so it is
// prepared once per chunk and the same chunk serves every salt.
//
// innerloop_left is in and out. A short amplifier chunk shortens it, and the caller needs the
// shortened value for the progress accounting. rejects comes back for the caller to book, because
// only the caller knows which salts the chunk is about to be tested against.

static int amp_prepare (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u64 innerloop_pos, u64 *innerloop_left_io, const pw_transform_t *transform, u64 *rejects)
{
  combinator_ctx_t     *combinator_ctx     = hashcat_ctx->combinator_ctx;
  hashconfig_t         *hashconfig         = hashcat_ctx->hashconfig;
  user_options_t       *user_options       = hashcat_ctx->user_options;
  user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  u64 innerloop_left = innerloop_left_io[0];

  rejects[0] = 0;

  // initialize and copy amplifiers

  if (user_options->slow_candidates == true)
  {
  }
  else
  {
    // The device engine reads its rules out of the same constant slice, so it is staged for it too. It
    // is the one thing the two engines share: the cell belongs to the engine and the word list to the
    // straight kernel, but a rule chunk is a rule chunk.

    if ((user_options_extra->attack_kern == ATTACK_KERN_STRAIGHT) || ((user_options_extra->attack_kern == ATTACK_KERN_PCFG) && (pcfg_dev_rules (user_options) == 1)))
    {
      if (hc_dev_memcpy_d2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_RULES_C], 0, device_param->d_buf[HC_DEV_BUF_RULES], innerloop_pos * sizeof (kernel_rule_t), innerloop_left * sizeof (kernel_rule_t)) == -1) return -1;
    }
    else if (user_options_extra->attack_kern == ATTACK_KERN_COMBI)
    {
      // -a 12 prepares its amplifier the same way whether the kernels are optimized or not, so it
      // sits in front of the test on them rather than once inside each of the two branches.

      // A -a 12 whose mask is the base word source amplifies with the wordlist, which is what -a 1
      // and -a 7 do, so it takes their path below rather than this one.

      if ((user_options->attack_mode == ATTACK_MODE_HYBRID) && (user_options_extra->base_source != BASE_SOURCE_MASK))
      {
        // Recorded where the other modes record it, so that build_plain and the status display can
        // rebuild this candidate from the same starting index without knowing how it was produced.

        device_param->kernel_params_mp_buf64[3] = innerloop_pos;
        device_param->kernel_params_mp_buf64[9] = 0;

        // A mask that is the one piece behind the base word is what the mask processor already
        // produces for -a 6, so it produces it here as well, on the device and without an upload.
        // Every other shape is cut into pieces that only the host knows how to lay out.

        const bool mask_on_device = (combinator_ctx->combs_mode == COMBINATOR_MODE_BASE_LEFT) && (hashcat_ctx->mask_ctx->has_q == false);

        device_param->combs_on_host = (mask_on_device == false);

        if (mask_on_device == true)
        {
          if (run_kernel_mp (hashcat_ctx, device_param, KERN_RUN_MP, innerloop_left) == -1) return -1;

          if (hc_dev_memcpy_d2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_COMBS_C], 0, device_param->d_buf[HC_DEV_BUF_COMBS], 0, innerloop_left * sizeof (pw_t)) == -1) return -1;

          innerloop_left_io[0] = innerloop_left;

          return 0;
        }

        u64 i = 0;
        u64 r = 0;

        if (hybrid_combs_fill (hashcat_ctx, device_param, innerloop_pos, innerloop_left, transform, &i, &r) == -1) return -1;

        rejects[0] += r;

        // A ?q word the transform refuses takes no amplifier item, so the chunk holds fewer items than
        // it was asked for. The ones it holds are the first ones in it, because the fill packs what it
        // accepted to the front and it zeroed the whole chunk before it started.

        innerloop_left = i;

        const u64 combs_size = innerloop_left * ((combinator_ctx->combs_mode != COMBINATOR_MODE_BASE_MIDDLE) ? 1 : COMBS_PIECE_CNT) * sizeof (pw_t);

        if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_COMBS_C], 0, device_param->combs_buf, combs_size) == -1) return -1;
      }
      else if (hashconfig->opti_type & OPTI_TYPE_OPTIMIZED_KERNEL)
      {
      }
      else
      {
        if (user_options_extra->base_source == BASE_SOURCE_MASK)
        {
          u64 i = 0;
          u64 r = 0;

          if (combs_buf_fill (hashcat_ctx, device_param, innerloop_left, transform, &i, &r) == -1) return -1;

          rejects[0] += r;

          for (u64 j = i; j < innerloop_left; j++)
          {
            memset (&device_param->combs_buf[j], 0, sizeof (pw_t));
          }

          innerloop_left = i;

          if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_COMBS_C], 0, device_param->combs_buf, innerloop_left * sizeof (pw_t)) == -1) return -1;
        }
      }
    }
    else if (user_options_extra->attack_kern == ATTACK_KERN_BF)
    {
      u64 off = innerloop_pos;

      device_param->kernel_params_mp_r_buf64[3] = off;

      if (run_kernel_mp (hashcat_ctx, device_param, KERN_RUN_MP_R, innerloop_left) == -1) return -1;

      if (hc_dev_memcpy_d2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_BFS_C], 0, device_param->d_buf[HC_DEV_BUF_BFS], 0, innerloop_left * sizeof (bf_t)) == -1) return -1;

      // The bitsliced -a 3 modes rebuild the staged chunk in place as their table. That has to happen
      // once for each staging, so it happens here.

      if (hashconfig->kern_bits & KERN_BIT_TM)
      {
        const u32 size_tm = device_param->size_tm;

        if (run_kernel_bzero (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_TM_C], size_tm) == -1) return -1;

        if (run_kernel_tm (hashcat_ctx, device_param) == -1) return -1;

        if (hc_dev_memcpy_d2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_BFS_C], 0, device_param->d_buf[HC_DEV_BUF_TM_C], 0, size_tm) == -1) return -1;

        if (hc_dev_queue_flush (hashcat_ctx, device_param) == -1) return -1;
      }
    }
  }

  // A short amplifier chunk is a short launch. The kernel takes its amplifier count from kernel_param
  // rather than from the size of the upload, so a chunk that lost items to a reject would otherwise be
  // padded out with whatever the last chunk left in the device buffer.

  device_param->kernel_param.il_cnt = innerloop_left;

  innerloop_left_io[0] = innerloop_left;

  return 0;
}

// Whether a slow hash launch may hold several amplifier items over the same base words.
//
// A slow hash applies its amplifier in a kernel of its own, one item over every base word of the
// batch, so a launch used to be exactly the batch. A short wordlist, or a wordlist shared out over
// several devices, then launches a fraction of what autotune sized: 57344 words on an RTX 4090 tuned
// for 5.4M ran mode 12700 at 123 MH/s, and at 238 MH/s with the launch filled. Several items over the
// same words fill it. The candidates are the same ones, in the same base word chunk, in fewer launches.

static bool slow_amp_pack (const hashcat_ctx_t *hashcat_ctx)
{
  const hashconfig_t         *hashconfig         = hashcat_ctx->hashconfig;
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  // a fast hash runs its amplifier inside the kernel, and slow candidates come without one

  if (hashconfig->attack_exec != ATTACK_EXEC_OUTSIDE_KERNEL) return false;

  if (user_options->slow_candidates == true) return false;

  // -a 9 reads the salt index off the work item id

  if (user_options->attack_mode == ATTACK_MODE_ASSOCIATION) return false;

  // the device engine's inner loop is a cell rather than a list of items

  if ((user_options_extra->attack_kern != ATTACK_KERN_STRAIGHT) && (user_options_extra->attack_kern != ATTACK_KERN_COMBI) && (user_options_extra->attack_kern != ATTACK_KERN_BF)) return false;

  // A hook or a bridge works on the launch from the host, one entry per work item, and both were
  // written for a launch that holds one candidate per base word.

  if (hashconfig->kern_bits & (KERN_BIT_HOOK12 | KERN_BIT_HOOK23)) return false;

  if (hashconfig->bridge_type != 0) return false;

  #ifdef WITH_BRAIN
  if (user_options->brain_client == true) return false;
  #endif

  return true;
}

// How many amplifier items one slow hash launch takes: as many as fill kernel_power, which is what
// autotune sized the launch for, and no more than the amplifier's staging buffer holds.

static u64 slow_amp_step (const hashcat_ctx_t *hashcat_ctx, const hc_device_param_t *device_param, const u64 pws_cnt)
{
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  // run_cracker () set amp_base_cnt from slow_amp_pack (), to pws_cnt or 0

  if (device_param->amp_base_cnt == 0) return 1;

  u64 items_max = KERNEL_RULES;

  if (user_options_extra->attack_kern == ATTACK_KERN_COMBI) items_max = KERNEL_COMBS;
  if (user_options_extra->attack_kern == ATTACK_KERN_BF)    items_max = KERNEL_BFS;

  const u64 items = device_param->kernel_power / pws_cnt;

  const u64 step = MAX (MIN (items, items_max), 1);

  return step;
}

// A paused run is waiting on a keypress. Polling the flag once a second means a device can sit idle
// for most of a second after the user presses resume, and a quit taken while paused waits the same
// way. Reading the flag costs nothing, so poll it ten times a second, which is what the monitor and
// the outfile check thread already do.

static void wait_while_paused (const status_ctx_t *status_ctx)
{
  while (status_ctx->devices_status == STATUS_PAUSED)
  {
    usleep (100000);
  }
}

// The modifier items a batch is tested with: the rules, the second wordlist or the mask. Under -S each
// base word arrives as a finished candidate, so there is one item. The device engine's inner loop is
// the rules it applies, or without them the cell, at the width the feed chose.

static u64 amp_loop_cnt (const hashcat_ctx_t *hashcat_ctx)
{
  const combinator_ctx_t     *combinator_ctx     = hashcat_ctx->combinator_ctx;
  const mask_ctx_t           *mask_ctx           = hashcat_ctx->mask_ctx;
  const straight_ctx_t       *straight_ctx       = hashcat_ctx->straight_ctx;
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  if (user_options->slow_candidates == true) return 1;

  u64 innerloop_cnt = 0;

  if      (user_options_extra->attack_kern == ATTACK_KERN_STRAIGHT) innerloop_cnt = straight_ctx->kernel_rules_cnt;
  else if (user_options_extra->attack_kern == ATTACK_KERN_COMBI)    innerloop_cnt = combinator_ctx->combs_cnt;
  else if (user_options_extra->attack_kern == ATTACK_KERN_BF)       innerloop_cnt = mask_ctx->bfs_cnt;
  else if (user_options_extra->attack_kern == ATTACK_KERN_PCFG)
  {
    if (pcfg_dev_rules (user_options) == 1) innerloop_cnt = straight_ctx->kernel_rules_cnt;
    else                                    innerloop_cnt = hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE].dev_il_cnt;
  }

  return innerloop_cnt;
}

// How many of those items one launch takes. A fast hash runs kernel_loops of them inside its kernel,
// and a slow hash as many as slow_amp_step () packs over the base words. A cell cannot be split: its
// digits say where a work item starts and the kernel counts up from zero, so a second chunk would
// emit the first chunk's candidates again. Without rules the cell is therefore one chunk.

static u64 amp_loop_step (const hashcat_ctx_t *hashcat_ctx, const hc_device_param_t *device_param, const u64 pws_cnt, const u64 innerloop_cnt)
{
  const hashconfig_t         *hashconfig         = hashcat_ctx->hashconfig;
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  if (user_options->slow_candidates == true) return 1;

  if ((user_options_extra->attack_kern == ATTACK_KERN_PCFG) && (pcfg_dev_rules (user_options) == 0)) return innerloop_cnt;

  if (hashconfig->attack_exec == ATTACK_EXEC_INSIDE_KERNEL) return device_param->kernel_loops;

  const u64 innerloop_step = slow_amp_step (hashcat_ctx, device_param, pws_cnt);

  return innerloop_step;
}

// The launches of the speed ring so far, summed over one of its arrays, their time or their base words.
// Entry 0 counts even when the ring is empty, which is where the -S stop below leaves its one launch.

static double speed_ring_sum (const hc_device_param_t *device_param, const double *ring)
{
  double total = ring[0];

  for (u32 speed_pos = 1; speed_pos < device_param->speed_pos; speed_pos++)
  {
    total += ring[speed_pos];
  }

  return total;
}

// The benchmark and --speed-only measure until the launches add up to four seconds, or until the speed
// ring is one entry short of full. Under -S only the last launch is kept. The stop sets
// speed_only_finish and says whether it did.

static bool speed_only_stop (hc_device_param_t *device_param, const bool slow_candidates)
{
  const double total_msec = speed_ring_sum (device_param, device_param->speed_msec);

  // it's unclear if 4s is enough to turn on boost mode for all backend device

  if ((total_msec > 4000) || (device_param->speed_pos == SPEED_CACHE - 1))
  {
    if (slow_candidates == true)
    {
      const u32 speed_pos = device_param->speed_pos;

      if (speed_pos > 0)
      {
        device_param->speed_cnt[0]   = device_param->speed_cnt[speed_pos - 1];
        device_param->speed_msec[0]  = device_param->speed_msec[speed_pos - 1];
        device_param->speed_words[0] = device_param->speed_words[speed_pos - 1];
      }

      device_param->speed_pos = 0;
    }

    device_param->speed_only_finish = true;

    return true;
  }

  return false;
}

// --progress-only reports outerloop_progress and outerloop_msec as one pair, and the measurement runs
// until it has spent enough time. That usually takes more batches of base words than the one this call
// was handed. Both sides come from the same entries of the speed ring. A launch's words are its share
// of the base words of its batch, the unit --keyspace, --skip and --limit count in, so the time is the
// time to test those words against every salt.

static void speed_only_window (hc_device_param_t *device_param)
{
  const double total_words = speed_ring_sum (device_param, device_param->speed_words);

  // The count reported is a whole number of base words and the pair is read as a rate, so the time
  // is scaled to the count that survives the rounding. A window covering less than one base word
  // then reports the rate it measured, instead of rounding that rate up to a whole word's worth.
  //
  // It goes in a field of its own rather than in outerloop_left. That one is the batch the device
  // is working on, and the status display turns it into an index into the candidate buffer, so a
  // measurement spanning several batches wrote an index that buffer never had.

  const u64 outerloop_progress = MAX ((u64) total_words, 1);

  double total_msec = speed_ring_sum (device_param, device_param->speed_msec);

  if (total_words > 0) total_msec *= (double) outerloop_progress / total_words;

  device_param->outerloop_progress = outerloop_progress;
  device_param->outerloop_msec     = total_msec;
}

// How many salts the next sweep launch tests, of the left_cnt still to test in this chunk, for a launch
// of work candidates per salt. The count was sized against the target on a launch of sweep_group_work
// candidates per salt. A launch with more of them takes at most proportionally longer, so it takes
// proportionally fewer salts, and one with fewer keeps the count. The salts left are spread evenly over
// the launches they need, so the launches of a chunk run the same length.
//
// The count never falls below the group autotune tuned the launch for and timed within the target. A
// launch is not always shorter for fewer salts: a kernel that hashes each candidate once per window of
// salts, as 5500 does, takes as long for part of a window as for all of it, and a smaller group would
// only hash the candidates again.

static u32 salt_sweep_group (const hc_device_param_t *device_param, const u32 left_cnt, const u64 work)
{
  double group_cnt = (double) device_param->sweep_group_cnt;

  if ((device_param->sweep_group_work > 0) && (work > device_param->sweep_group_work))
  {
    group_cnt = (group_cnt * (double) device_param->sweep_group_work) / (double) work;
  }

  group_cnt = MAX (group_cnt, (double) device_param->sweep_group_tuned);
  group_cnt = MAX (group_cnt, 1);

  if ((double) left_cnt <= group_cnt) return left_cnt;

  const u64 launches = CEILDIV ((u64) left_cnt, (u64) group_cnt);

  const u32 even_cnt = (u32) CEILDIV ((u64) left_cnt, launches);

  return even_cnt;
}

// The salts a launch of this work tests in the target time, from the kernel time of the launch that
// just tested group_cnt of them. It is the time autotune holds against the target as well. A launch
// takes about proportionally longer for more salts, so a group of that many runs about as long as the
// target.

static void salt_sweep_measured (const hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u32 group_cnt, const u64 work)
{
  const u32 exec_last = (device_param->exec_pos + EXEC_CACHE - 1) % EXEC_CACHE;

  const double exec_msec = device_param->exec_msec[exec_last];

  if (exec_msec <= 0) return;

  // A count past the live salts is kept, so a launch with more work is sized from what this one could
  // have tested rather than from the salts it had.

  const double fit = ((double) group_cnt * hashcat_ctx->backend_ctx->target_msec) / exec_msec;

  device_param->sweep_group_cnt  = (u32) MIN (MAX (fit, 1), (double) 0xffffffff);
  device_param->sweep_group_work = work;
}

// The sweep of a device whose kernels test many salts in one launch, see module_salt_sweep (). A launch
// takes longer the more salts it tests, and one over every live salt of a long list ran far past the
// target. So the live salts go in groups of one launch each, sized to the target by
// salt_sweep_group (), and the first one is the group autotune tuned the launch for, see
// autotune_sweep_group ().
//
// A launch books for each salt of its group what a launch of its own would have booked, so the
// progress counters, the speed and --progress-only read as they do for a sweep that launches salt by
// salt. The kernel walks only the salts of its group, listed by position in the sweep buffer, and
// check_cracked () drops a second crack of a digest that is already cracked.

static int salt_sweep_launch (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u32 highest_pw_len, const u64 pws_pos, const u64 pws_cnt, const u64 launch_cnt, const u64 launch_step, const u64 innerloop_left, const u64 innerloop_cnt, const double salt_share, const u32 *live_salts, const u32 live_cnt)
{
  const hashes_t       *hashes       = hashcat_ctx->hashes;
  status_ctx_t         *status_ctx   = hashcat_ctx->status_ctx;
  const user_options_t *user_options = hashcat_ctx->user_options;

  u32 *sweep_buf_host = device_param->sweep_buf_host;

  const u64 work = launch_cnt * innerloop_left;

  u32 live_pos = 0;

  while (live_pos < live_cnt)
  {
    wait_while_paused (status_ctx);

    const u32 group_want = salt_sweep_group (device_param, live_cnt - live_pos, work);

    // A salt cracked since the list was built, possibly by another device, books the chunk as done
    // and is not counted as tested. The kernel tests the rest of the group, not the whole list. The
    // list carries the position of each salt, and the kernel reads the salt through it, so
    // mark_hash () still names the salt of the list.

    u32 group_cnt = 0;

    hc_thread_mutex_lock (status_ctx->mux_counter);

    while ((live_pos < live_cnt) && (group_cnt < group_want))
    {
      const u32 salt_pos = live_salts[live_pos];

      live_pos++;

      if (hashes->salts_shown[salt_pos] == 1)
      {
        status_ctx->words_progress_done[salt_pos] += launch_step;

        continue;
      }

      sweep_buf_host[group_cnt] = salt_pos;

      group_cnt++;
    }

    hc_thread_mutex_unlock (status_ctx->mux_counter);

    if (group_cnt == 0) continue;

    if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_SWEEP_BUF], 0, sweep_buf_host, (u64) group_cnt * sizeof (u32)) == -1) return -1;

    // The launch answers for every digest of the list, so the digest fields span all of them, and
    // mark_hash () has room for a crack of any of them.

    device_param->kernel_param.salts_cnt           = group_cnt;
    device_param->kernel_param.salt_pos_host       = 0;
    device_param->kernel_param.digests_cnt         = hashes->digests_cnt;
    device_param->kernel_param.digests_offset_host = 0;

    if (choose_kernel (hashcat_ctx, device_param, highest_pw_len, pws_pos, launch_cnt, device_param->launch_chunk_kind, 0, false) == -1) return -1;

    salt_sweep_measured (hashcat_ctx, device_param, group_cnt, work);

    if (status_ctx->run_thread_level2 == true)
    {
      const double speed_msec = hc_timer_get (device_param->timer_speed);

      hc_timer_set (&device_param->timer_speed);

      u32 speed_pos = device_param->speed_pos;

      device_param->speed_cnt[speed_pos] = launch_step * group_cnt;

      device_param->speed_msec[speed_pos] = speed_msec;

      device_param->speed_words[speed_pos] = (((double) pws_cnt * (double) innerloop_left) / (double) innerloop_cnt) * salt_share * (double) group_cnt;

      speed_pos++;

      if (speed_pos == SPEED_CACHE)
      {
        speed_pos = 0;
      }

      device_param->speed_pos = speed_pos;

      hc_thread_mutex_lock (status_ctx->mux_counter);

      for (u32 group_pos = 0; group_pos < group_cnt; group_pos++) status_ctx->words_progress_done[sweep_buf_host[group_pos]] += launch_step;

      hc_thread_mutex_unlock (status_ctx->mux_counter);
    }

    if (user_options->speed_only == true)
    {
      if (speed_only_stop (device_param, user_options->slow_candidates) == true) return 0;
    }

    if (check_cracked (hashcat_ctx, device_param) == -1) return -1;

    if (status_ctx->run_thread_level2 == false) break;
  }

  return 0;
}

// The salt loop inside the amplifier loop, for every attack. The amplifier runs in chunks of as many
// items as one launch takes, and every live salt sees a chunk before any salt sees the next one. A salt
// that cracks early then stops costing anything for the rest of the sweep, and the good candidates
// reach every hash first.
//
// This does not reduce the work needed to exhaust a keyspace. Salt s is cracked by the same candidate
// in any order and consumes the same number of launches getting there. What the order changes is
// where the cracks land in time, which is what matters for every run that is stopped before it
// exhausts.
//
// The amplifier chunk, and the candidates a slow hash builds from it, are prepared once and shared by
// every salt the chunk is tested against.
//
// -a 9 takes each work item's salt from its position in the batch. One launch therefore covers the
// salt of every base word in it, and the kernel ignores the salt the host names. Its sweep is that one
// launch, and no cracked salt may skip it, because the same launch carries the other salts' words.

static int run_cracker_loop (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u64 pws_pos, const u64 pws_cnt, const u32 highest_pw_len, const pw_transform_t *transform)
{
  const hashes_t             *hashes             = hashcat_ctx->hashes;
  status_ctx_t               *status_ctx         = hashcat_ctx->status_ctx;
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  const bool association = (user_options->attack_mode == ATTACK_MODE_ASSOCIATION);

  const u32 salts_cnt = salts_in_turn (hashcat_ctx);

  // The salts still worth testing, rebuilt once per amplifier chunk. With the salt loop innermost a
  // cracked salt would otherwise cost a loop iteration and a kernel parameter update on every
  // amplifier step, and a hash list can hold millions of them.

  u32 *live_salts = (u32 *) hcmalloc (salts_cnt * sizeof (u32));

  if (live_salts == NULL) return -1;

  // Back to the first amplifier word, once for this batch. Every salt reads the same amplifier, so it is
  // read once and the chunk is shared.

  if ((user_options_extra->attack_kern == ATTACK_KERN_COMBI) && (user_options_extra->base_source == BASE_SOURCE_MASK))
  {
    if (generic_thread_seek (hashcat_ctx, GENERIC_ROLE_AMP, device_param->device_id, 0) != 0)
    {
      hcfree (live_salts);

      return -1;
    }
  }

  const u64 innerloop_cnt  = amp_loop_cnt (hashcat_ctx);
  const u64 innerloop_step = amp_loop_step (hashcat_ctx, device_param, pws_cnt, innerloop_cnt);

  // The share of a base word's work that one launch does: one salt out of all of them, or under -a 9
  // the only salt the word has.

  const double salt_share = 1.0 / (double) salts_cnt;

  int rc_final = 0;

  for (u64 innerloop_pos = 0; innerloop_pos < innerloop_cnt; innerloop_pos += innerloop_step)
  {
    wait_while_paused (status_ctx);

    u64 innerloop_left = MIN (innerloop_cnt - innerloop_pos, innerloop_step);

    hc_thread_mutex_lock (status_ctx->mux_display);

    device_param->innerloop_pos  = innerloop_pos;
    device_param->innerloop_left = innerloop_left;

    device_param->kernel_param.il_cnt = innerloop_left;

    hc_thread_mutex_unlock (status_ctx->mux_display);

    // A cracked salt is credited for this chunk and dropped from the sweep. The credit is the whole
    // chunk, before rejects shorten it. A live salt books the rejected items as rejected and the rest as
    // done, and a cracked salt books all of them as done.
    //
    // Every device credits the cracked salts, so the counters are taken under the same lock as the
    // launches below book theirs. The credit is worked out at the first cracked salt only, because for
    // the PCFG device engine it is a pass over the cells of the batch.

    u32 live_cnt = 0;

    u64 cracked_step = 0;

    hc_thread_mutex_lock (status_ctx->mux_counter);

    for (u32 salt_pos = 0; salt_pos < salts_cnt; salt_pos++)
    {
      if ((association == false) && (hashes->salts_shown[salt_pos] == 1))
      {
        if (cracked_step == 0) cracked_step = progress_step (hashcat_ctx, device_param, pws_cnt, innerloop_left);

        status_ctx->words_progress_done[salt_pos] += cracked_step;

        continue;
      }

      live_salts[live_cnt] = salt_pos;

      live_cnt++;
    }

    hc_thread_mutex_unlock (status_ctx->mux_counter);

    // Every salt is cracked, possibly by another device. A cracked salt never becomes live again, so
    // nothing in this batch is left to test.

    if (live_cnt == 0) break;

    // Stage the modifier chunk shared by the salt sweep.

    u64 amp_rejects = 0;

    if (amp_prepare (hashcat_ctx, device_param, innerloop_pos, &innerloop_left, transform, &amp_rejects) == -1)
    {
      rc_final = -1;

      break;
    }

    // An amplifier line that filled no slot is missing for every salt the chunk is tested against, so
    // each of them books it as rejected.

    if (amp_rejects > 0)
    {
      hc_thread_mutex_lock (status_ctx->mux_counter);

      for (u32 live_pos = 0; live_pos < live_cnt; live_pos++) combs_buf_reject (hashcat_ctx, live_salts[live_pos], pws_cnt, amp_rejects);

      hc_thread_mutex_unlock (status_ctx->mux_counter);
    }

    // Every amplifier item in the chunk was rejected, so there is nothing to launch. A slow hash's
    // amplifier kernel reads item zero without asking how many there are, and would run on whatever the
    // last chunk left behind.

    if (innerloop_left == 0) continue;

    const u64 launch_cnt = (device_param->amp_base_cnt > 0) ? pws_cnt * innerloop_left : pws_cnt;

    hc_timer_t timer_prepare;

    pipe_mark (&timer_prepare);

    if (prepare_candidates (hashcat_ctx, device_param, launch_cnt) == -1)
    {
      rc_final = -1;

      break;
    }

    pipe_acc (device_param, PIPE_INIT, &timer_prepare);

    // A new chunk for the launch records, see launch_salt_t. A fast launch's loop position keeps the full
    // and the short chunks apart in the same way.

    device_param->launch_chunk++;
    device_param->launch_chunk_kind = (innerloop_left == innerloop_step) ? 0 : 1;

    // What one launch of this chunk books, whichever salt it runs for. A PCFG batch sums it over its
    // cells, so it is counted once here rather than once per salt.

    const u64 launch_step = progress_step (hashcat_ctx, device_param, pws_cnt, innerloop_left);

    if (device_param->salt_sweep == true)
    {
      if (salt_sweep_launch (hashcat_ctx, device_param, highest_pw_len, pws_pos, pws_cnt, launch_cnt, launch_step, innerloop_left, innerloop_cnt, salt_share, live_salts, live_cnt) == -1)
      {
        rc_final = -1;

        break;
      }

      if (device_param->speed_only_finish == true) break;

      if (status_ctx->run_thread_level2 == false) break;

      continue;
    }

    for (u32 live_pos = 0; live_pos < live_cnt; live_pos++)
    {
      wait_while_paused (status_ctx);

      const u32 salt_pos = live_salts[live_pos];

      // A salt cracked by an earlier salt in this same chunk is dropped here rather than at the top of
      // the next one, because the list is only rebuilt once per chunk.

      if ((association == false) && (hashes->salts_shown[salt_pos] == 1))
      {
        hc_thread_mutex_lock (status_ctx->mux_counter);

        status_ctx->words_progress_done[salt_pos] += launch_step;

        hc_thread_mutex_unlock (status_ctx->mux_counter);

        continue;
      }

      const salt_t *salt_buf = &hashes->salts_buf[salt_pos];

      device_param->kernel_param.salt_pos_host       = salt_pos;
      device_param->kernel_param.digests_cnt         = salt_buf->digests_cnt;
      device_param->kernel_param.digests_offset_host = salt_buf->digests_offset;

      if (choose_kernel (hashcat_ctx, device_param, highest_pw_len, pws_pos, launch_cnt, device_param->launch_chunk_kind, salt_pos, false) == -1)
      {
        rc_final = -1;

        break;
      }

      // A benchmark launch that ran past the target on its own was cut short inside choose_kernel (), which
      // put its candidates and its time into the speed ring itself. Only its base words are added here.
      // Nothing but the benchmark sets speed_only_finish.

      if (device_param->speed_only_finish == true)
      {
        const u32 cut_pos = device_param->speed_pos - 1;

        device_param->speed_words[cut_pos] = ((double) device_param->speed_cnt[cut_pos] / (double) innerloop_cnt) * salt_share;
      }
      else if (status_ctx->run_thread_level2 == true)
      {
        const double speed_msec = hc_timer_get (device_param->timer_speed);

        hc_timer_set (&device_param->timer_speed);

        u32 speed_pos = device_param->speed_pos;

        device_param->speed_cnt[speed_pos] = launch_step;

        device_param->speed_msec[speed_pos] = speed_msec;

        // The base words this launch got through, which --progress-only answers in: its chunk of the
        // amplifier for every base word in the batch, for the share of the salts it ran for.

        device_param->speed_words[speed_pos] = (((double) pws_cnt * (double) innerloop_left) / (double) innerloop_cnt) * salt_share;

        speed_pos++;

        if (speed_pos == SPEED_CACHE)
        {
          speed_pos = 0;
        }

        device_param->speed_pos = speed_pos;

        hc_thread_mutex_lock (status_ctx->mux_counter);

        if (association == true)
        {
          for (u64 association_pos = 0; association_pos < pws_cnt; association_pos++) status_ctx->words_progress_done[pws_pos + association_pos] += innerloop_left;
        }
        else
        {
          status_ctx->words_progress_done[salt_pos] += launch_step;
        }

        hc_thread_mutex_unlock (status_ctx->mux_counter);
      }

      if (user_options->speed_only == true)
      {
        if (speed_only_stop (device_param, user_options->slow_candidates) == true) break;
      }

      if (check_cracked (hashcat_ctx, device_param) == -1)
      {
        rc_final = -1;

        break;
      }

      if (status_ctx->run_thread_level2 == false) break;
    }

    if (rc_final == -1) break;

    if (device_param->speed_only_finish == true) break;

    if (status_ctx->run_thread_level2 == false) break;
  }

  if ((rc_final == 0) && (user_options->speed_only == true)) speed_only_window (device_param);

  hcfree (live_salts);

  return rc_final;
}

int run_cracker (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u128 pws_pos_arg, const u64 pws_cnt)
{
  user_options_t        *user_options       = hashcat_ctx->user_options;
  user_options_extra_t  *user_options_extra = hashcat_ctx->user_options_extra;

  // Where this batch starts, as the launch reads it. Everything below passes this to the kernel as
  // kernel_param.pws_pos, and in -a 9 that is not a position in the keyspace at all: the kernel adds
  // its own work item id to it and uses the sum to pick a salt and a digest, so what it wants is where
  // the batch starts in the salt array.
  //
  // The two are the same number while a feed covers one round. A feed covering several writes them
  // round major, so the keyspace runs on past the last salt and starts over, and the salt the batch
  // begins at is the offset taken modulo the salt count. get_work () cuts a batch at the round
  // boundary, so one reduced offset is true for every word in the batch.
  //
  // The progress counters -a 9 keeps are indexed by salt as well, so they take the reduced offset for
  // the same reason.
  //
  // Every other mode passes kernel_param.pws_pos through unread, so a position past 2^64 keeps only
  // its low half there. The positions that matter travel in device_param, at full width.

  u64 pws_pos = u128_lo (pws_pos_arg);

  if (user_options->attack_mode == ATTACK_MODE_ASSOCIATION)
  {
    const u32 salts_cnt = hashcat_ctx->hashes->salts_cnt;

    if (salts_cnt > 0) pws_pos = u128_lo (pws_pos_arg % salts_cnt);
  }

  // do the on-the-fly combinator mode encoding

  // The amplifier's transform. It is set up here rather than per chunk because the iconv descriptor
  // inside it is expensive to open and belongs to this thread for the whole launch. -k is the rule for
  // this side of the candidate.

  pw_transform_t transform;

  if (pw_transform_init (&transform, hashcat_ctx, GENERIC_ROLE_AMP, (int) user_options_extra->rule_len_amp, user_options_extra->rule_buf_amp) == -1) return -1;

  // find highest password length, this is for optimization stuff

  u32 highest_pw_len = 0;

  if (user_options->slow_candidates == true)
  {
    /*
    for (u64 pws_idx = 0; pws_idx < pws_cnt; pws_idx++)
    {
      pw_idx_t *pw_idx = device_param->pws_idx + pws_idx;

      highest_pw_len = MAX (highest_pw_len, pw_idx->len);
    }
    */
  }
  else
  {
    if (user_options_extra->attack_kern == ATTACK_KERN_STRAIGHT)
    {
    }
    else if (user_options_extra->attack_kern == ATTACK_KERN_COMBI)
    {
    }
    else if (user_options_extra->attack_kern == ATTACK_KERN_BF)
    {
      highest_pw_len = device_param->kernel_params_mp_l_buf32[4]
                     + device_param->kernel_params_mp_l_buf32[5];
    }
  }

  // we make use of this in status view

  device_param->outerloop_msec = 0;
  device_param->outerloop_pos  = 0;
  device_param->outerloop_left = pws_cnt;

  // prepare_candidates () hands the amp kernel the base word count and check_cracked () takes a crack's
  // work item apart with it, and both run inside the loop below

  device_param->amp_base_cnt = (slow_amp_pack (hashcat_ctx) == true) ? pws_cnt : 0;

  const int rc_final = run_cracker_loop (hashcat_ctx, device_param, pws_pos, pws_cnt, highest_pw_len, &transform);

  device_param->amp_base_cnt = 0;

  pw_transform_term (&transform);

  return rc_final;
}

int backend_ctx_init (hashcat_ctx_t *hashcat_ctx)
{
  backend_ctx_t  *backend_ctx  = hashcat_ctx->backend_ctx;

  // The JSON form is selected by --machine-readable (its historic meaning for --pipeline-stats) or
  // by the --json umbrella flag, like the other machine-readable surfaces.
  pipe_enable (hashcat_ctx->user_options->pipeline_stats, (hashcat_ctx->user_options->machine_readable == true) || (hashcat_ctx->user_options->json == true));

  // Sized for the worst case, every device needing its own four kernels, so a claim never has to
  // grow the table while another thread is walking it.

  backend_ctx->kernel_builds = (kernel_build_t *) hccalloc (DEVICES_MAX * KERNEL_BUILDS_PER_DEVICE, sizeof (kernel_build_t));

  if (backend_ctx->kernel_builds == NULL)
  {
    event_log_error (hashcat_ctx, "Cannot allocate memory for the kernel build table.");

    return -1;
  }

  backend_ctx->kernel_builds_cnt = 0;

  hc_thread_mutex_init (backend_ctx->mux_kernel_build);
  hc_thread_cond_init  (backend_ctx->cond_kernel_build);
  user_options_t *user_options = hashcat_ctx->user_options;

  backend_ctx->enabled = false;

  if (user_options->usage      > 0)    return 0;
  if (user_options->hash_info  > 0)    return 0;

  if (user_options->keyspace  == true) return 0;
  if (user_options->left      == true) return 0;
  if (user_options->show      == true) return 0;
  if (user_options->version   == true) return 0;
  if (user_options->identify  == true) return 0;

  hc_device_param_t *devices_param = (hc_device_param_t *) hccalloc (DEVICES_MAX, sizeof (hc_device_param_t));

  if (devices_param == NULL)
  {
    event_log_error (hashcat_ctx, "Cannot allocate memory for the device parameter table.");

    hcfree (backend_ctx->kernel_builds);

    backend_ctx->kernel_builds = NULL;

    return -1;
  }

  backend_ctx->devices_param = devices_param;

  // Virtual devices on one physical device build byte-identical programs, and a program is what the
  // per-device host memory is made of. Sharing it costs nothing measurable and saves the lot.
  //
  // ON BY DEFAULT, because the case that needs it cannot ask for it: a bridge makes one virtual
  // device per unit, and a machine small enough to run out of memory does so during device setup,
  // where the devices that do not fit are simply dropped. Eleven units on a 4 GB machine lost two of
  // them that way, and the user's only clue was one line in the middle of the startup log.
  //
  // `HASHCAT_CLSHARE=0` turns it off. It is worth having, because the one thing sharing changes that
  // nothing else does is putting every clone in ONE context, and how a driver behaves with several
  // command queues on one context is a property of the driver. Measured with no speed change on
  // PoCL, on Intel's OpenCL CPU runtime and on AMD's GPU driver. NVIDIA and Metal have not been
  // measured, which is the reason the switch still exists.

  const char *clshare_env = getenv ("HASHCAT_CLSHARE");

  backend_ctx->opencl_program_share = (clshare_env == NULL) ? true : (atoi (clshare_env) != 0);

  /**
   * Load and map CUDA library calls, then init CUDA
   */

  int rc_cuda_init = -1;

  if (user_options->backend_ignore_cuda == false)
  {
    backend_ctx->init_phase = BACKEND_PHASE_CUDA;

    CUDA_PTR *cuda = (CUDA_PTR *) hcmalloc (sizeof (CUDA_PTR));

    backend_ctx->cuda = cuda;

    rc_cuda_init = cuda_init (hashcat_ctx);

    if (rc_cuda_init == -1)
    {
      backend_ctx->rc_cuda_init = rc_cuda_init;

      cuda_close (hashcat_ctx);
    }

    /**
     * Load and map NVRTC library calls
     */

    NVRTC_PTR *nvrtc = (NVRTC_PTR *) hcmalloc (sizeof (NVRTC_PTR));

    backend_ctx->nvrtc = nvrtc;

    int rc_nvrtc_init = nvrtc_init (hashcat_ctx);

    if (rc_nvrtc_init == -1)
    {
      backend_ctx->rc_nvrtc_init = rc_nvrtc_init;

      nvrtc_close (hashcat_ctx);
    }

    /**
     * Check if both CUDA and NVRTC were load successful
     */

    if ((rc_cuda_init == 0) && (rc_nvrtc_init == 0))
    {
      // A CUDA install this build cannot use disables CUDA and nothing else. It used to end the
      // process, so a machine with an old toolkit and a working OpenCL device could not run at all,
      // while the same situation on HIP or Metal only costs that backend. There is no --force for
      // this either, so the user had no way past it. Whatever else the machine has is still worth
      // running on, and the warning says which backend went away.

      // The floor is CUDA 12.0, which is what Ubuntu 24.04 delivers from its own archive: the
      // toolkit there is nvidia-cuda-toolkit 12.0.140 and the oldest driver it offers is 535, which
      // carries CUDA 12.2. A user on that distribution with nothing but its own packages meets it.

      bool cuda_usable = true;

      // nvrtc version

      int nvrtc_major = 0;
      int nvrtc_minor = 0;

      if (hc_nvrtcVersion (hashcat_ctx, &nvrtc_major, &nvrtc_minor) == -1)
      {
        cuda_usable = false;
      }
      else
      {
        int nvrtc_driver_version = (nvrtc_major * 1000) + (nvrtc_minor * 10);

        backend_ctx->nvrtc_driver_version = nvrtc_driver_version;

        if (nvrtc_driver_version < HC_MIN_CUDA_VERSION)
        {
          event_log_warning (hashcat_ctx, "Outdated NVIDIA NVRTC driver version '%d' detected! Falling back to OpenCL...", nvrtc_driver_version);
          event_log_warning (hashcat_ctx, "See hashcat.net for officially supported NVIDIA CUDA Toolkit versions.");
          event_log_warning (hashcat_ctx, NULL);

          cuda_usable = false;
        }
      }

      // cuda version

      if (cuda_usable == true)
      {
        int cuda_driver_version = 0;

        if (hc_cuDriverGetVersion (hashcat_ctx, &cuda_driver_version) == -1)
        {
          cuda_usable = false;
        }
        else
        {
          backend_ctx->cuda_driver_version = cuda_driver_version;

          if (cuda_driver_version < HC_MIN_CUDA_VERSION)
          {
            event_log_warning (hashcat_ctx, "Outdated NVIDIA CUDA driver version '%d' detected! Falling back to OpenCL...", cuda_driver_version);
            event_log_warning (hashcat_ctx, "See hashcat.net for officially supported NVIDIA CUDA Toolkit versions.");
            event_log_warning (hashcat_ctx, NULL);

            cuda_usable = false;
          }
        }
      }

      if (cuda_usable == false)
      {
        rc_cuda_init  = -1;
        rc_nvrtc_init = -1;

        backend_ctx->rc_cuda_init  = rc_cuda_init;
        backend_ctx->rc_nvrtc_init = rc_nvrtc_init;

        cuda_close  (hashcat_ctx);
        nvrtc_close (hashcat_ctx);
      }
    }
    else
    {
      rc_cuda_init  = -1;
      rc_nvrtc_init = -1;

      cuda_close  (hashcat_ctx);
      nvrtc_close (hashcat_ctx);
    }
  }

  /**
   * Load and map HIP library calls, then init HIP
   */

  int rc_hip_init = -1;

  if (user_options->backend_ignore_hip == false)
  {
    backend_ctx->init_phase = BACKEND_PHASE_HIP;

    HIP_PTR *hip = (HIP_PTR *) hcmalloc (sizeof (HIP_PTR));

    backend_ctx->hip = hip;

    rc_hip_init = hip_init (hashcat_ctx);

    if (rc_hip_init == -1)
    {
      backend_ctx->rc_hip_init = rc_hip_init;

      hip_close (hashcat_ctx);
    }

    /**
     * Load and map HIPRTC library calls
     */

    HIPRTC_PTR *hiprtc = (HIPRTC_PTR *) hcmalloc (sizeof (HIPRTC_PTR));

    backend_ctx->hiprtc = hiprtc;

    int rc_hiprtc_init = hiprtc_init (hashcat_ctx);

    if (rc_hiprtc_init == -1)
    {
      backend_ctx->rc_hiprtc_init = rc_hiprtc_init;

      hiprtc_close (hashcat_ctx);
    }

    /**
     * Check if both HIP and HIPRTC were load successful
     */

    if ((rc_hip_init == 0) && (rc_hiprtc_init == 0))
    {
      // hip version

      int hip_driverVersion;

      if (hc_hipDriverGetVersion (hashcat_ctx, &hip_driverVersion) == -1) return -1;

      backend_ctx->hip_driverVersion = hip_driverVersion;

      int hip_runtimeVersion;

      if (hc_hipRuntimeGetVersion (hashcat_ctx, &hip_runtimeVersion) == -1) return -1;

      backend_ctx->hip_runtimeVersion = hip_runtimeVersion;

      // One floor on both platforms, 6.2.0, which AMD publishes for Ubuntu 24.04 as 6.2.4, so the
      // floor distribution can reach it. Windows had 404 and Linux had this, and the two were not
      // even the same scale: HIP reports a packed value like 70260201 for 7.2.60201, so 404 was a
      // number no modern runtime could fall below and the Windows check passed everything. hashcat
      // has seen both scales, which is why the version is decoded the way the status display decodes
      // it rather than assumed.

      if (hip_runtimeVersion < HC_MIN_HIP_VERSION)
      {
        if (hip_runtimeVersion > 1000)
        {
          const int hip_version_major = (hip_runtimeVersion - 0) / 10000000;
          const int hip_version_minor = (hip_runtimeVersion - (hip_version_major * 10000000)) / 100000;
          const int hip_version_patch = (hip_runtimeVersion - (hip_version_major * 10000000) - (hip_version_minor * 100000));

          event_log_warning (hashcat_ctx, "Unsupported AMD HIP runtime version '%d.%d.%d' detected! Falling back to OpenCL...", hip_version_major, hip_version_minor, hip_version_patch);
        }
        else
        {
          event_log_warning (hashcat_ctx, "Unsupported AMD HIP runtime version '%d.%d' detected! Falling back to OpenCL...", hip_runtimeVersion / 100, hip_runtimeVersion % 10);
        }

        event_log_warning (hashcat_ctx, NULL);

        rc_hip_init    = -1;
        rc_hiprtc_init = -1;

        backend_ctx->rc_hip_init    = rc_hip_init;
        backend_ctx->rc_hiprtc_init = rc_hiprtc_init;

        backend_ctx->hip    = NULL;
        backend_ctx->hiprtc = NULL;

        // if we call this, opencl stops working?! so we just zero the pointer
        // this causes a memleak and an open filehandle but what can we do?
        // hip_close    (hashcat_ctx);
        // hiprtc_close (hashcat_ctx);
      }
    }
    else
    {
      rc_hip_init    = -1;
      rc_hiprtc_init = -1;

      backend_ctx->rc_hip_init    = rc_hip_init;
      backend_ctx->rc_hiprtc_init = rc_hiprtc_init;

      backend_ctx->hip = NULL;

      // if we call this, opencl stops working?! so we just zero the pointer
      // this causes a memleak and an open filehandle but what can we do?
      // hip_close    (hashcat_ctx);
      // hiprtc_close (hashcat_ctx);
    }
  }

  /**
   * Init Metal runtime
   */

  int rc_metal_init = -1;

  #if defined (__APPLE__)
  if (user_options->backend_ignore_metal == false)
  {
    backend_ctx->init_phase = BACKEND_PHASE_METAL;

    MTL_PTR *mtl = (MTL_PTR *) hcmalloc (sizeof (MTL_PTR));

    backend_ctx->mtl = mtl;

    rc_metal_init = mtl_init (hashcat_ctx);

    if (rc_metal_init == 0)
    {
      // What Metal needs is a macOS version, and macOS is willing to say what it is. The check used to
      // read a build number out of Metal.framework's own version.plist and refuse anything under 200.
      // That number is 373.7 on macOS 26.6 and it tracks neither a Metal feature set nor an OS
      // release, so it could not express the requirement and nobody reading it could tell what was
      // being asked for.
      //
      // macOS 13 is the real floor. MTLCompileOptions.optimizationLevel arrived there and the Metal
      // backend sets it, so an older system cannot build kernels the way this one does.

      bool metal_usable = true;

      if (__builtin_available (HC_MIN_MACOS, *))
      {
        // supported
      }
      else
      {
        event_log_warning (hashcat_ctx, "Apple Metal needs macOS " HC_MIN_MACOS_TEXT " or later. Falling back to OpenCL...");
        event_log_warning (hashcat_ctx, NULL);

        metal_usable = false;
      }

      // The version string is still read, because the status display shows it and the kernel cache
      // key is built from it, so a macOS upgrade has to invalidate cached kernels. It comes out of a
      // private file inside the framework, which is the only place Apple puts it, so a failure to
      // read it disables Metal rather than ending the run: without it the cache key cannot tell two
      // macOS versions apart, and that is worse than not using Metal.

      if (metal_usable == true)
      {
        size_t version_len = 0;

        if ((hc_mtlRuntimeGetVersionString (hashcat_ctx, NULL, &version_len) == -1) || (version_len == 0))
        {
          event_log_warning (hashcat_ctx, "Could not read the Apple Metal runtime version. Falling back to OpenCL...");
          event_log_warning (hashcat_ctx, NULL);

          metal_usable = false;
        }
        else
        {
          backend_ctx->metal_runtimeVersionStr = (char *) hcmalloc (version_len + 1);

          if (hc_mtlRuntimeGetVersionString (hashcat_ctx, backend_ctx->metal_runtimeVersionStr, &version_len) == -1)
          {
            event_log_warning (hashcat_ctx, "Could not read the Apple Metal runtime version. Falling back to OpenCL...");
            event_log_warning (hashcat_ctx, NULL);

            metal_usable = false;
          }
        }
      }

      if (metal_usable == false)
      {
        rc_metal_init = -1;

        backend_ctx->rc_metal_init = rc_metal_init;

        mtl_close (hashcat_ctx);
      }
    }
    else
    {
      rc_metal_init = -1;

      backend_ctx->rc_metal_init = rc_metal_init;

      mtl_close (hashcat_ctx);
    }
  }
  #endif // __APPLE__

  /**
   * Load and map OpenCL library calls
   */

  int rc_ocl_init = -1;

  if (user_options->backend_ignore_opencl == false)
  {
    backend_ctx->init_phase = BACKEND_PHASE_OPENCL;

    OCL_PTR *ocl = (OCL_PTR *) hcmalloc (sizeof (OCL_PTR));

    backend_ctx->ocl = ocl;

    rc_ocl_init = ocl_init (hashcat_ctx);

    if (rc_ocl_init == -1)
    {
      ocl_close (hashcat_ctx);
    }

    /**
     * return if both CUDA and OpenCL initialization failed
     */

    if ((rc_cuda_init == -1) && (rc_hip_init == -1) && (rc_ocl_init == -1) && (rc_metal_init == -1))
    {
      #if defined (__APPLE__)
      event_log_error (hashcat_ctx, "ATTENTION! No OpenCL, Metal, HIP or CUDA compatible platform found.");
      #else
      event_log_error (hashcat_ctx, "ATTENTION! No OpenCL, HIP or CUDA compatible platform found.");
      #endif

      event_log_warning (hashcat_ctx, "You are probably missing the OpenCL, CUDA or HIP runtime installation.");
      event_log_warning (hashcat_ctx, NULL);

      #if defined (__linux__)
      event_log_warning (hashcat_ctx, "* AMD GPUs on Linux require this driver:");
      event_log_warning (hashcat_ctx, "  \"AMD Radeon Software for Linux\" with \"ROCm\"");
      #elif defined (_WIN)
      event_log_warning (hashcat_ctx, "* AMD GPUs on Windows require this driver:");
      event_log_warning (hashcat_ctx, "  \"AMD Adrenalin Edition\" and \"AMD HIP SDK\"");
      #endif

      event_log_warning (hashcat_ctx, "* Intel and AMD CPUs require this runtime:");
      event_log_warning (hashcat_ctx, "  \"Intel CPU Runtime for OpenCL\" or PoCL");

      event_log_warning (hashcat_ctx, "* Intel GPUs require this driver:");
      event_log_warning (hashcat_ctx, "  \"Intel Graphics Compute Runtime\" aka NEO");

      event_log_warning (hashcat_ctx, "* NVIDIA GPUs require this runtime and driver:");
      event_log_warning (hashcat_ctx, "  \"NVIDIA CUDA Toolkit\" (both runtime and driver included)");
      event_log_warning (hashcat_ctx, NULL);

      return -1;
    }

    /**
     * Some permission pre-check, because AMDGPU-PRO Driver crashes if the user has no permission to do this
     */

    if (ocl_check_dri (hashcat_ctx) == -1) return -1;
  }

  /**
   * Backend device selection
   */

  if (setup_backend_devices_filter (hashcat_ctx, user_options->backend_devices, backend_ctx->backend_devices_filter) == false)
  {
    status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

    return -1;
  }

  /**
   * OpenCL device type selection
   */

  cl_device_type opencl_device_types_filter;

  if (setup_opencl_device_types_filter (hashcat_ctx, user_options->opencl_device_types, &opencl_device_types_filter) == false)
  {
    status_set_rc_error (hashcat_ctx, RC_FINAL_ERROR_COMMAND);

    return -1;
  }

  backend_ctx->opencl_device_types_filter = opencl_device_types_filter;

  /**
   * CUDA API: init
   */

  if (backend_ctx->cuda)
  {
    backend_ctx->init_phase = BACKEND_PHASE_CUDA;

    if (hc_cuInit (hashcat_ctx, 0) == -1)
    {
      cuda_close (hashcat_ctx);
    }
  }

  /**
   * HIP API: init
   */

  if (backend_ctx->hip)
  {
    backend_ctx->init_phase = BACKEND_PHASE_HIP;

    if (hc_hipInit (hashcat_ctx, 0) == -1)
    {
      hip_close (hashcat_ctx);
    }
  }

  /**
   * OpenCL API: init
   */

  if (backend_ctx->ocl)
  {
    #define FREE_OPENCL_CTX_ON_ERROR          \
    do {                                      \
      hcfree (opencl_platforms);              \
      hcfree (opencl_platforms_devices);      \
      hcfree (opencl_platforms_devices_cnt);  \
      hcfree (opencl_platforms_name);         \
      hcfree (opencl_platforms_vendor);       \
      hcfree (opencl_platforms_vendor_id);    \
      hcfree (opencl_platforms_version);      \
    } while (0)

    cl_platform_id *opencl_platforms             = (cl_platform_id *) hccalloc (CL_PLATFORMS_MAX, sizeof (cl_platform_id));
    cl_uint         opencl_platforms_cnt         = 0;
    cl_device_id  **opencl_platforms_devices     = (cl_device_id **)  hccalloc (CL_PLATFORMS_MAX, sizeof (cl_device_id *));
    cl_uint        *opencl_platforms_devices_cnt = (cl_uint *)        hccalloc (CL_PLATFORMS_MAX, sizeof (cl_uint));
    char          **opencl_platforms_name        = (char **)          hccalloc (CL_PLATFORMS_MAX, sizeof (char *));
    char          **opencl_platforms_vendor      = (char **)          hccalloc (CL_PLATFORMS_MAX, sizeof (char *));
    cl_uint        *opencl_platforms_vendor_id   = (cl_uint *)        hccalloc (CL_PLATFORMS_MAX, sizeof (cl_uint));
    char          **opencl_platforms_version     = (char **)          hccalloc (CL_PLATFORMS_MAX, sizeof (char *));

    backend_ctx->init_phase = BACKEND_PHASE_OPENCL;

    if (hc_clGetPlatformIDs (hashcat_ctx, CL_PLATFORMS_MAX, opencl_platforms, &opencl_platforms_cnt) == -1)
    {
      opencl_platforms_cnt = 0;

      FREE_OPENCL_CTX_ON_ERROR;

      ocl_close (hashcat_ctx);
    }

    if (opencl_platforms_cnt > 0)
    {
      for (u32 opencl_platforms_idx = 0; opencl_platforms_idx < opencl_platforms_cnt; opencl_platforms_idx++)
      {
        opencl_platforms_name[opencl_platforms_idx]        = "N/A";
        opencl_platforms_vendor[opencl_platforms_idx]      = "N/A";
        opencl_platforms_version[opencl_platforms_idx]     = "N/A";
        opencl_platforms_devices[opencl_platforms_idx]     = NULL;
        opencl_platforms_vendor_id[opencl_platforms_idx]   = 0;
        opencl_platforms_devices_cnt[opencl_platforms_idx] = 0;

        cl_platform_id opencl_platform = opencl_platforms[opencl_platforms_idx];

        size_t param_value_size = 0;

        // platform vendor

        if (hc_clGetPlatformInfo (hashcat_ctx, opencl_platform, CL_PLATFORM_VENDOR, 0, NULL, &param_value_size) == -1) continue;

        char *opencl_platform_vendor = (char *) hcmalloc (param_value_size);

        if (hc_clGetPlatformInfo (hashcat_ctx, opencl_platform, CL_PLATFORM_VENDOR, param_value_size, opencl_platform_vendor, NULL) == -1)
        {
          hcfree (opencl_platform_vendor);

          continue;
        }

        opencl_platforms_vendor[opencl_platforms_idx] = opencl_platform_vendor;

        // platform name

        if (hc_clGetPlatformInfo (hashcat_ctx, opencl_platform, CL_PLATFORM_NAME, 0, NULL, &param_value_size) == -1) continue;

        char *opencl_platform_name = (char *) hcmalloc (param_value_size);

        if (hc_clGetPlatformInfo (hashcat_ctx, opencl_platform, CL_PLATFORM_NAME, param_value_size, opencl_platform_name, NULL) == -1)
        {
          hcfree (opencl_platform_name);

          continue;
        }

        opencl_platforms_name[opencl_platforms_idx] = opencl_platform_name;

        // platform version

        if (hc_clGetPlatformInfo (hashcat_ctx, opencl_platform, CL_PLATFORM_VERSION, 0, NULL, &param_value_size) == -1) continue;

        char *opencl_platform_version = (char *) hcmalloc (param_value_size);

        if (hc_clGetPlatformInfo (hashcat_ctx, opencl_platform, CL_PLATFORM_VERSION, param_value_size, opencl_platform_version, NULL) == -1)
        {
          hcfree (opencl_platform_version);

          continue;
        }

        opencl_platforms_version[opencl_platforms_idx] = opencl_platform_version;

        hc_string_trim_leading (opencl_platform_version);

        hc_string_trim_trailing (opencl_platform_version);

        // find our own platform vendor because pocl and mesa are pushing original vendor_id through opencl
        // this causes trouble with vendor id based macros
        // we'll assign generic to those without special optimization available

        cl_uint opencl_platform_vendor_id = 0;

        if (strcmp (opencl_platform_vendor, CL_VENDOR_AMD1) == 0)
        {
          opencl_platform_vendor_id = VENDOR_ID_AMD;
        }
        else if (strcmp (opencl_platform_vendor, CL_VENDOR_AMD2) == 0)
        {
          opencl_platform_vendor_id = VENDOR_ID_AMD;
        }
        else if (strcmp (opencl_platform_vendor, CL_VENDOR_AMD_USE_INTEL) == 0)
        {
          opencl_platform_vendor_id = VENDOR_ID_AMD_USE_INTEL;
        }
        else if (strcmp (opencl_platform_vendor, CL_VENDOR_APPLE) == 0)
        {
          opencl_platform_vendor_id = VENDOR_ID_APPLE;
        }
        else if (strcmp (opencl_platform_vendor, CL_VENDOR_INTEL_BEIGNET) == 0)
        {
          opencl_platform_vendor_id = VENDOR_ID_INTEL_BEIGNET;
        }
        else if (strcmp (opencl_platform_vendor, CL_VENDOR_INTEL_SDK) == 0)
        {
          opencl_platform_vendor_id = VENDOR_ID_INTEL_SDK;
        }
        else if (strcmp (opencl_platform_vendor, CL_VENDOR_MESA) == 0)
        {
          // Mesa answers CL_PLATFORM_VENDOR as Mesa/X.org, which is what CL_VENDOR_MESA holds. It
          // used to hold plain Mesa, so this never matched anything and rusticl was landing on
          // VENDOR_ID_GENERIC. Nothing keys off VENDOR_ID_MESA today, so this changes no behaviour,
          // it makes the id mean what its name says.

          opencl_platform_vendor_id = VENDOR_ID_MESA;
        }
        else if (strcmp (opencl_platform_vendor, CL_VENDOR_NV) == 0)
        {
          opencl_platform_vendor_id = VENDOR_ID_NV;
        }
        else if (strcmp (opencl_platform_vendor, CL_VENDOR_POCL) == 0)
        {
          opencl_platform_vendor_id = VENDOR_ID_POCL;
        }
        else if (strcmp (opencl_platform_vendor, CL_VENDOR_MICROSOFT) == 0)
        {
          opencl_platform_vendor_id = VENDOR_ID_MICROSOFT;
        }
        else
        {
          opencl_platform_vendor_id = VENDOR_ID_GENERIC;
        }

        opencl_platforms_vendor_id[opencl_platforms_idx] = opencl_platform_vendor_id;

        cl_device_id *opencl_platform_devices = (cl_device_id *) hccalloc (DEVICES_MAX, sizeof (cl_device_id));

        cl_uint opencl_platform_devices_cnt = 0;

        const int CL_rc = hc_clGetDeviceIDs (hashcat_ctx, opencl_platform, CL_DEVICE_TYPE_ALL, DEVICES_MAX, opencl_platform_devices, &opencl_platform_devices_cnt);

        // they conflict with hip/cuda AND with opencl devices
        if (opencl_platform_vendor_id == VENDOR_ID_MICROSOFT) opencl_platform_devices_cnt = 0;

        if (CL_rc == -1)
        {
          // Special handling for CL_DEVICE_NOT_FOUND, see: https://github.com/hashcat/hashcat/issues/2455

          #define IGNORE_DEVICE_NOT_FOUND 1

          if (IGNORE_DEVICE_NOT_FOUND)
          {
            //backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

            OCL_PTR *ocl = (OCL_PTR *) backend_ctx->ocl;

            const cl_int CL_err = ocl->clGetDeviceIDs (opencl_platform, CL_DEVICE_TYPE_ALL, DEVICES_MAX, opencl_platform_devices, &opencl_platform_devices_cnt);

            if (CL_err == CL_DEVICE_NOT_FOUND && opencl_platform_devices_cnt > 0)
            {
              // we ignore this error
            }
            else
            {
              hcfree (opencl_platform_devices);

              continue;
            }
          }
          else
          {
            hcfree (opencl_platform_devices);

            continue;
          }
        }

        /* no longer used
        opencl_platform_devices_cnt *= user_options->backend_devices_virtual;

        for (int i = opencl_platform_devices_cnt - 1; i >= 0; i--)
        {
          opencl_platform_devices[i] = opencl_platform_devices[backend_device_idx_real_from_virtual (i, user_options->backend_devices_virtual)];
        }
        */

        opencl_platforms_devices[opencl_platforms_idx]     = opencl_platform_devices;
        opencl_platforms_devices_cnt[opencl_platforms_idx] = opencl_platform_devices_cnt;
      }

      if (user_options->opencl_device_types == NULL)
      {
        /**
         * OpenCL device types:
         *   In case the user did not specify --opencl-device-types and the user runs hashcat in a system with only a CPU only he probably want to use that CPU.
         */

        cl_device_type opencl_device_types_all = 0;

        for (u32 opencl_platforms_idx = 0; opencl_platforms_idx < opencl_platforms_cnt; opencl_platforms_idx++)
        {
          cl_device_id *opencl_platform_devices     = opencl_platforms_devices[opencl_platforms_idx];
          cl_uint       opencl_platform_devices_cnt = opencl_platforms_devices_cnt[opencl_platforms_idx];

          for (u32 opencl_platform_devices_idx = 0; opencl_platform_devices_idx < opencl_platform_devices_cnt; opencl_platform_devices_idx++)
          {
            cl_device_id opencl_device = opencl_platform_devices[opencl_platform_devices_idx];

            cl_device_type opencl_device_type;

            if (hc_clGetDeviceInfo (hashcat_ctx, opencl_device, CL_DEVICE_TYPE, sizeof (opencl_device_type), &opencl_device_type, NULL) == -1)
            {
              FREE_OPENCL_CTX_ON_ERROR;

              return -1;
            }

            opencl_device_types_all |= opencl_device_type;
          }
        }

        // In such a case, automatically enable CPU device type support, since it's disabled by default.

        if ((opencl_device_types_all & CL_DEVICE_TYPE_GPU) == 0)
        {
          opencl_device_types_filter |= CL_DEVICE_TYPE_CPU;
        }

        // In another case, when the user uses --stdout, using CPU devices is much faster to setup
        // If we have a CPU device, force it to be used. Narrowing the filter to CPU is only safe
        // while the user has named no device of their own: a -d picking a GPU would otherwise be
        // left matching nothing, and the run ends saying no device is usable while naming the -d
        // that is not the reason.

        if ((user_options->stdout_flag == true) && (user_options->backend_devices == NULL))
        {
          if (opencl_device_types_all & CL_DEVICE_TYPE_CPU)
          {
            opencl_device_types_filter = CL_DEVICE_TYPE_CPU;
          }
        }

        backend_ctx->opencl_device_types_filter = opencl_device_types_filter;
      }
    }

    backend_ctx->opencl_platforms             = opencl_platforms;
    backend_ctx->opencl_platforms_cnt         = opencl_platforms_cnt;
    backend_ctx->opencl_platforms_devices     = opencl_platforms_devices;
    backend_ctx->opencl_platforms_devices_cnt = opencl_platforms_devices_cnt;
    backend_ctx->opencl_platforms_name        = opencl_platforms_name;
    backend_ctx->opencl_platforms_vendor      = opencl_platforms_vendor;
    backend_ctx->opencl_platforms_vendor_id   = opencl_platforms_vendor_id;
    backend_ctx->opencl_platforms_version     = opencl_platforms_version;

    #undef FREE_OPENCL_CTX_ON_ERROR
  }

  /**
   * Final checks
   */

  if ((backend_ctx->cuda == NULL) && (backend_ctx->hip == NULL) && (backend_ctx->ocl == NULL) && (backend_ctx->mtl == NULL))
  {
    #if defined (__APPLE__)
    event_log_error (hashcat_ctx, "ATTENTION! No OpenCL, Metal, HIP or CUDA compatible platform found.");
    #else
    event_log_error (hashcat_ctx, "ATTENTION! No OpenCL, HIP or CUDA compatible platform found.");
    #endif

    event_log_warning (hashcat_ctx, "You are probably missing the OpenCL, CUDA or HIP runtime installation.");
    event_log_warning (hashcat_ctx, NULL);

    #if defined (__linux__)
    event_log_warning (hashcat_ctx, "* AMD GPUs on Linux require this driver:");
    event_log_warning (hashcat_ctx, "  \"AMD Radeon Software for Linux\" with \"ROCm\"");
    #elif defined (_WIN)
    event_log_warning (hashcat_ctx, "* AMD GPUs on Windows require this driver:");
    event_log_warning (hashcat_ctx, "  \"AMD Adrenalin Edition\" and \"AMD HIP SDK\"");
    #endif

    event_log_warning (hashcat_ctx, "* Intel and AMD CPUs require this runtime:");
    event_log_warning (hashcat_ctx, "  \"Intel CPU Runtime for OpenCL\" or PoCL");

    event_log_warning (hashcat_ctx, "* Intel GPUs require this driver:");
    event_log_warning (hashcat_ctx, "  \"Intel Graphics Compute Runtime\" aka NEO");

    event_log_warning (hashcat_ctx, "* NVIDIA GPUs require this runtime and driver:");
    event_log_warning (hashcat_ctx, "  \"NVIDIA CUDA Toolkit\" (both runtime and driver included)");
    event_log_warning (hashcat_ctx, NULL);

    hcfree (backend_ctx->devices_param);

    backend_ctx->devices_param = NULL;

    return -1;
  }

  backend_ctx->enabled = true;

  return 0;
}

void backend_ctx_destroy (hashcat_ctx_t *hashcat_ctx)
{
  backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  hc_thread_cond_delete  (backend_ctx->cond_kernel_build);
  hc_thread_mutex_delete (backend_ctx->mux_kernel_build);

  for (int i = 0; i < backend_ctx->kernel_builds_cnt; i++) hcfree (backend_ctx->kernel_builds[i].cached_file);

  hcfree (backend_ctx->kernel_builds);

  backend_ctx->kernel_builds     = NULL;
  backend_ctx->kernel_builds_cnt = 0;

  // backend_ctx_init () can stop with enabled still false after loading a runtime or allocating
  // the device list, so everything below is given back whatever enabled says. Each step does
  // nothing for what was never made.

  #if defined (__APPLE__)
  hcfree (backend_ctx->metal_runtimeVersionStr);

  backend_ctx->metal_runtimeVersionStr = NULL;

  mtl_close (hashcat_ctx);
  #endif

  hcfree (backend_ctx->devices_param);

  if (backend_ctx->ocl)
  {
    hcfree (backend_ctx->opencl_platforms);
    hcfree (backend_ctx->opencl_platforms_devices);
    hcfree (backend_ctx->opencl_platforms_devices_cnt);
    hcfree (backend_ctx->opencl_platforms_name);
    hcfree (backend_ctx->opencl_platforms_vendor);
    hcfree (backend_ctx->opencl_platforms_vendor_id);
    hcfree (backend_ctx->opencl_platforms_version);
  }

  nvrtc_close  (hashcat_ctx);
  hiprtc_close (hashcat_ctx);

  cuda_close   (hashcat_ctx);
  hip_close    (hashcat_ctx);
  ocl_close    (hashcat_ctx);

  memset (backend_ctx, 0, sizeof (backend_ctx_t));
}

// Append one physical device to the inventory, in backend device order. Called by each backend before
// it lets virtualization rewrite its device count, because after that point the count describes a
// clone list and not the machine.

static void backend_ctx_physical_device_add (backend_ctx_t *backend_ctx, const cl_device_type opencl_device_type)
{
  if (backend_ctx->physical_devices_cnt >= DEVICES_MAX) return;

  backend_ctx->physical_devices_type[backend_ctx->physical_devices_cnt] = opencl_device_type;

  backend_ctx->physical_devices_cnt++;
}

static void backend_ctx_devices_init_cuda (hashcat_ctx_t *hashcat_ctx, int *virthost, int *virthost_finder, int *backend_devices_idx, int *bridge_link_device)
{
  const bridge_ctx_t   *bridge_ctx    = hashcat_ctx->bridge_ctx;
        backend_ctx_t  *backend_ctx   = hashcat_ctx->backend_ctx;
        user_options_t *user_options  = hashcat_ctx->user_options;

  hc_device_param_t    *devices_param = backend_ctx->devices_param;

  bool is_virtualized = ((user_options->backend_devices_virtmulti > 1) || (bridge_ctx->enabled == true)) ? true : false;

  int virtmulti = (bridge_ctx->enabled == true) ? bridge_ctx->get_unit_count (hashcat_ctx, bridge_ctx->platform_context) : (int) user_options->backend_devices_virtmulti;

  int cuda_devices_cnt    = 0;
  int cuda_devices_active = 0;

  if (backend_ctx->cuda)
  {
    // device count

    if (hc_cuDeviceGetCount (hashcat_ctx, &cuda_devices_cnt) == -1)
    {
      cuda_close (hashcat_ctx);
    }

    // the machine as it is, recorded before the block below rewrites the count for virtualization

    for (int i = 0; i < cuda_devices_cnt; i++) backend_ctx_physical_device_add (backend_ctx, CL_DEVICE_TYPE_GPU);

    if (is_virtualized == true)
    {
      if ((*virthost == -1) && (*virthost_finder <= cuda_devices_cnt))
      {
        cuda_devices_cnt = virtmulti;

        *virthost = *virthost_finder - 1;
      }
      else
      {
        *virthost_finder -= cuda_devices_cnt;

        cuda_devices_cnt = 0;
      }
    }

    backend_ctx->cuda_devices_cnt = cuda_devices_cnt;

    // device specific

    for (int cuda_devices_idx = 0; cuda_devices_idx < cuda_devices_cnt; cuda_devices_idx++, (*backend_devices_idx)++)
    {
      const u32 device_id = *backend_devices_idx;

      const u32 cuda_devices_idx_real = (is_virtualized == true) ? *virthost : cuda_devices_idx;

      hc_device_param_t *device_param = &devices_param[*backend_devices_idx];

      device_param->device_id = device_id;

      // a virtual device IS a bridge unit, so the unit index comes from the loop rather than from
      // a count of the survivors. Counting survivors would hand the first one unit 0, and -d would
      // then run a different unit than the one the user asked for

      if (is_virtualized == true)
      {
        device_param->bridge_link_device = cuda_devices_idx;
        device_param->is_virtual         = (cuda_devices_idx > 0);
      }

      backend_ctx->backend_device_from_cuda[cuda_devices_idx] = *backend_devices_idx;

      CUdevice cuda_device;

      if (hc_cuDeviceGet (hashcat_ctx, &cuda_device, cuda_devices_idx_real) == -1)
      {
        device_skip (device_param, "cuDeviceGet() failed");

        continue;
      }

      device_param->cuda_device = cuda_device;

      device_param->is_cuda   = true;
      device_param->is_hip    = false;
      device_param->is_metal  = false;
      device_param->is_opencl = false;

      device_param->use_opencl12 = false;
      device_param->use_opencl20 = false;
      device_param->use_opencl30 = false;

      // device_name

      char *device_name = (char *) hcmalloc (HCBUFSIZ_TINY);

      if (hc_cuDeviceGetName (hashcat_ctx, device_name, HCBUFSIZ_TINY, cuda_device) == -1)
      {
        device_skip (device_param, "cuDeviceGetName() failed");

        hcfree (device_name);

        continue;
      }

      device_param->device_name = device_name;

      hc_string_trim_leading (device_name);

      hc_string_trim_trailing (device_name);

      // regsPerBlock

      int max_registers_per_block = 0;

      if (hc_cuDeviceGetAttribute (hashcat_ctx, &max_registers_per_block, CU_DEVICE_ATTRIBUTE_MAX_REGISTERS_PER_BLOCK, cuda_device) == -1)
      {
        device_skip (device_param, "cuDeviceGetAttribute() failed");

        continue;
      }

      device_param->regsPerBlock = max_registers_per_block;

      // regsPerMultiprocessor

      int max_registers_per_multiprocessor = 0;

      if (hc_cuDeviceGetAttribute (hashcat_ctx, &max_registers_per_multiprocessor, CU_DEVICE_ATTRIBUTE_MAX_REGISTERS_PER_MULTIPROCESSOR, cuda_device) == -1)
      {
        device_skip (device_param, "cuDeviceGetAttribute() failed");

        continue;
      }

      device_param->regsPerMultiprocessor = max_registers_per_multiprocessor;

      // unified memory

      int device_host_unified_memory = 0;

      if (hc_cuDeviceGetAttribute (hashcat_ctx, &device_host_unified_memory, CU_DEVICE_ATTRIBUTE_INTEGRATED, cuda_device) == -1)
      {
        device_skip (device_param, "cuDeviceGetAttribute() failed");

        continue;
      }

      device_param->device_host_unified_memory = device_host_unified_memory;

      // device_processors

      int device_processors = 0;

      if (hc_cuDeviceGetAttribute (hashcat_ctx, &device_processors, CU_DEVICE_ATTRIBUTE_MULTIPROCESSOR_COUNT, cuda_device) == -1)
      {
        device_skip (device_param, "cuDeviceGetAttribute() failed");

        continue;
      }

      device_param->device_processors = device_processors;

      // device_processor_threads

      int device_processor_threads = 0;

      if (hc_cuDeviceGetAttribute (hashcat_ctx, &device_processor_threads, CU_DEVICE_ATTRIBUTE_MAX_THREADS_PER_MULTIPROCESSOR, cuda_device) == -1) device_processor_threads = 0;

      device_param->device_processor_threads = device_processor_threads;

      // device_cache_size

      int device_cache_size = 0;

      if (hc_cuDeviceGetAttribute (hashcat_ctx, &device_cache_size, CU_DEVICE_ATTRIBUTE_L2_CACHE_SIZE, cuda_device) == -1) device_cache_size = 0;

      device_param->device_cache_size = (u64) device_cache_size;

      // The same number again, kept apart because this one carries where it came from and is the
      // only one a build decision is allowed to rest on. CUDA answers the real L2 here.

      if (device_cache_size > 0)
      {
        device_param->device_l2_cache_size   = (u64) device_cache_size;
        device_param->device_l2_cache_source = L2_SOURCE_RUNTIME;
      }

      // device_global_mem, device_maxmem_alloc, device_available_mem

      size_t bytes = 0;

      if (hc_cuDeviceTotalMem (hashcat_ctx, &bytes, cuda_device) == -1)
      {
        device_skip (device_param, "cuDeviceTotalMem() failed");

        continue;
      }

      device_param->device_global_mem = (u64) bytes;

      device_param->device_maxmem_alloc = (u64) bytes;

      device_param->device_available_mem = 0;

      // warp size

      int cuda_warp_size = 0;

      if (hc_cuDeviceGetAttribute (hashcat_ctx, &cuda_warp_size, CU_DEVICE_ATTRIBUTE_WARP_SIZE, cuda_device) == -1)
      {
        device_skip (device_param, "cuDeviceGetAttribute() failed");

        continue;
      }

      device_param->cuda_warp_size = cuda_warp_size;

      // sm_minor, sm_major

      int sm_major = 0;
      int sm_minor = 0;

      if (hc_cuDeviceGetAttribute (hashcat_ctx, &sm_major, CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR, cuda_device) == -1)
      {
        device_skip (device_param, "cuDeviceGetAttribute() failed");

        continue;
      }

      if (hc_cuDeviceGetAttribute (hashcat_ctx, &sm_minor, CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MINOR, cuda_device) == -1)
      {
        device_skip (device_param, "cuDeviceGetAttribute() failed");

        continue;
      }

      device_param->sm_major = sm_major;
      device_param->sm_minor = sm_minor;

      // device_maxworkgroup_size

      int device_maxworkgroup_size = 0;

      if (hc_cuDeviceGetAttribute (hashcat_ctx, &device_maxworkgroup_size, CU_DEVICE_ATTRIBUTE_MAX_THREADS_PER_BLOCK, cuda_device) == -1)
      {
        device_skip (device_param, "cuDeviceGetAttribute() failed");

        continue;
      }

      device_param->device_maxworkgroup_size = device_maxworkgroup_size;

      // max_clock_frequency

      int device_maxclock_frequency = 0;

      if (hc_cuDeviceGetAttribute (hashcat_ctx, &device_maxclock_frequency, CU_DEVICE_ATTRIBUTE_CLOCK_RATE, cuda_device) == -1)
      {
        device_skip (device_param, "cuDeviceGetAttribute() failed");

        continue;
      }

      device_param->device_maxclock_frequency = device_maxclock_frequency / 1000;

      // pcie_bus, pcie_device, pcie_function

      int pci_domain_id_nv  = 0;
      int pci_bus_id_nv     = 0;
      int pci_slot_id_nv    = 0;

      if (hc_cuDeviceGetAttribute (hashcat_ctx, &pci_domain_id_nv, CU_DEVICE_ATTRIBUTE_PCI_DOMAIN_ID, cuda_device) == -1)
      {
        device_skip (device_param, "cuDeviceGetAttribute() failed");

        continue;
      }

      if (hc_cuDeviceGetAttribute (hashcat_ctx, &pci_bus_id_nv, CU_DEVICE_ATTRIBUTE_PCI_BUS_ID, cuda_device) == -1)
      {
        device_skip (device_param, "cuDeviceGetAttribute() failed");

        continue;
      }

      if (hc_cuDeviceGetAttribute (hashcat_ctx, &pci_slot_id_nv, CU_DEVICE_ATTRIBUTE_PCI_DEVICE_ID, cuda_device) == -1)
      {
        device_skip (device_param, "cuDeviceGetAttribute() failed");

        continue;
      }

      device_param->pcie_domain   = (u8) (pci_domain_id_nv);
      device_param->pcie_bus      = (u8) (pci_bus_id_nv);
      device_param->pcie_device   = (u8) (pci_slot_id_nv >> 3);
      device_param->pcie_function = (u8) (pci_slot_id_nv & 7);

      // kernel_exec_timeout

      int kernel_exec_timeout = 0;

      if (hc_cuDeviceGetAttribute (hashcat_ctx, &kernel_exec_timeout, CU_DEVICE_ATTRIBUTE_KERNEL_EXEC_TIMEOUT, cuda_device) == -1)
      {
        device_skip (device_param, "cuDeviceGetAttribute() failed");

        continue;
      }

      device_param->kernel_exec_timeout = kernel_exec_timeout;

      // warp size

      int warp_size = 0;

      if (hc_cuDeviceGetAttribute (hashcat_ctx, &warp_size, CU_DEVICE_ATTRIBUTE_WARP_SIZE, cuda_device) == -1)
      {
        device_skip (device_param, "cuDeviceGetAttribute() failed");

        continue;
      }

      device_param->device_preferred_wgs_multiple = warp_size;

      // max_shared_memory_per_block

      int max_shared_memory_per_block = 0;

      if (hc_cuDeviceGetAttribute (hashcat_ctx, &max_shared_memory_per_block, CU_DEVICE_ATTRIBUTE_MAX_SHARED_MEMORY_PER_BLOCK_OPTIN, cuda_device) == -1)
      {
        device_skip (device_param, "cuDeviceGetAttribute() failed");

        continue;
      }

      if (max_shared_memory_per_block < 32768)
      {
        event_log_error (hashcat_ctx, "* Device #%u: This device's shared buffer size is too small.", device_id + 1);

        device_skip (device_param, "shared memory below 32768 bytes");
      }

      device_param->device_local_mem_size = max_shared_memory_per_block;

      // device_max_constant_buffer_size

      int device_max_constant_buffer_size = 0;

      if (hc_cuDeviceGetAttribute (hashcat_ctx, &device_max_constant_buffer_size, CU_DEVICE_ATTRIBUTE_TOTAL_CONSTANT_MEMORY, cuda_device) == -1)
      {
        device_skip (device_param, "cuDeviceGetAttribute() failed");

        continue;
      }

      if (device_max_constant_buffer_size < 65536)
      {
        event_log_error (hashcat_ctx, "* Device #%u: This device's local mem size is too small.", device_id + 1);

        device_skip (device_param, "constant memory below 65536 bytes");
      }

      // some attributes have to be hardcoded values because they are used for instance in the build options

      device_param->device_local_mem_type     = CL_LOCAL;
      device_param->opencl_device_type        = CL_DEVICE_TYPE_GPU;
      device_param->opencl_device_vendor_id   = VENDOR_ID_NV;
      device_param->opencl_platform_vendor_id = VENDOR_ID_NV;

      // or in the cached kernel checksum

      device_param->opencl_device_version     = "";
      device_param->opencl_driver_version     = "";

      // or just to make sure they are not NULL

      device_param->opencl_device_vendor     = "";
      device_param->opencl_device_c_version  = "";

      // skipped

      if (backend_ctx->backend_devices_filter[device_id] == 1)
      {
        device_skip (device_param, NULL);
      }

      #if !defined (__APPLE__)
      if ((backend_ctx->opencl_device_types_filter & CL_DEVICE_TYPE_GPU) == 0)
      {
        device_skip (device_param, NULL);
      }
      #endif

      if ((device_param->opencl_platform_vendor_id == VENDOR_ID_NV) && (device_param->opencl_device_vendor_id == VENDOR_ID_NV))
      {
        backend_ctx->need_nvml = true;
      }

      // common driver check

      if (device_param->skipped == false)
      {
        if ((user_options->force == false) && (user_options->backend_info == 0))
        {
          // CUDA does not support query nvidia driver version, therefore no driver checks here
          // IF needed, could be retrieved using nvmlSystemGetDriverVersion()

          if (device_param->sm_major < 5)
          {
            if (user_options->quiet == false)
            {
              event_log_warning (hashcat_ctx, "* Device #%u: This hardware has outdated CUDA compute capability (%u.%u).", device_id + 1, device_param->sm_major, device_param->sm_minor);
              event_log_warning (hashcat_ctx, "             For modern OpenCL performance, upgrade to hardware that supports");
              event_log_warning (hashcat_ctx, "             CUDA compute capability version 5.0 (Maxwell) or higher.");
            }
          }

          // v7: all our kernels should stay within watchdog range, this is no longer mandatory

          // if (device_param->kernel_exec_timeout != 0)
          // {
          //   if ((user_options->quiet == false) && (is_virtualized == false))
          //   {
          //     event_log_advice (hashcat_ctx, "* Device #%u: WARNING! Kernel exec timeout is not disabled.", device_id + 1);
          //     event_log_advice (hashcat_ctx, "             This may cause \"CL_OUT_OF_RESOURCES\" or related errors.");
          //     event_log_advice (hashcat_ctx, "             To disable the timeout, see: https://hashcat.net/q/timeoutpatch");
          //   }
          // }
        }

        // activate device moved below, at end
      }

      // instruction set

      // bcrypt optimization?
      //const int rc_cuCtxSetCacheConfig = hc_cuCtxSetCacheConfig (hashcat_ctx, CU_FUNC_CACHE_PREFER_SHARED);
      //
      //if (rc_cuCtxSetCacheConfig == -1) return -1;

      const int sm = (device_param->sm_major * 10) + device_param->sm_minor;

      device_param->has_add   = (sm >= 12) ? true : false;
      device_param->has_addc  = (sm >= 12) ? true : false;
      device_param->has_sub   = (sm >= 12) ? true : false;
      device_param->has_subc  = (sm >= 12) ? true : false;
      device_param->has_bfe   = (sm >= 20) ? true : false;
      device_param->has_lop3  = (sm >= 50) ? true : false;
      device_param->has_shfw  = (sm >= 32) ? true : false;

      // A device that has already been ruled out gets no context. Creating one costs as much as
      // creating one for a device that will be used, and it reserves memory on a card this run is
      // never going to touch. CUDA is the only backend that builds a context while enumerating, so
      // it is the only one that pays this: a box of 8 cards running one agent per card with -d
      // builds 8 contexts per agent and uses 1 of them.
      //
      // The context exists here to answer cuMemGetInfo () below, and the only caller that wants that
      // figure for a device it will not run on is backend_info, which exists to report it.

      if ((device_param->skipped == true) && (user_options->backend_info == 0)) continue;

      // one-time init cuda context

      if (hc_cuCtxCreate (hashcat_ctx, &device_param->cuda_context, CU_CTX_SCHED_BLOCKING_SYNC, device_param->cuda_device) == -1)
      {
        device_skip (device_param, "cuCtxCreate() failed");

        continue;
      }

      // cuCtxCreate () makes the new context current on this thread as well as creating it, so it
      // has to come back off before the next device pushes its own. Without this the main thread
      // finishes enumeration carrying one stale entry per device on its context stack, and every
      // later push and pop is balanced against that instead of against an empty stack.

      CUcontext cuda_context_unused;

      if (hc_cuCtxPopCurrent (hashcat_ctx, &cuda_context_unused) == -1)
      {
        device_skip (device_param, "cuCtxPopCurrent() failed");

        continue;
      }

      if (hc_cuCtxPushCurrent (hashcat_ctx, device_param->cuda_context) == -1)
      {
        device_skip (device_param, "cuCtxPushCurrent() failed");

        continue;
      }

      // device_available_mem

      size_t free  = 0;
      size_t total = 0;

      if (hc_cuMemGetInfo (hashcat_ctx, &free, &total) == -1)
      {
        device_skip (device_param, "cuMemGetInfo() failed");

        continue;
      }

      device_param->device_available_mem = (u64) free;

      device_param->device_available_mem_source = MEM_SOURCE_RUNTIME;

      CUcontext cuda_context_popped;

      if (hc_cuCtxPopCurrent (hashcat_ctx, &cuda_context_popped) == -1)
      {
        device_skip (device_param, "cuCtxPopCurrent() failed");

        continue;
      }

      /**
       * activate device
       */

      if (device_param->skipped == false)
      {
        if (is_virtualized == false) device_param->bridge_link_device = (*bridge_link_device)++;

        cuda_devices_active++;
      }
    }
  }

  backend_ctx->cuda_devices_cnt     = cuda_devices_cnt;
  backend_ctx->cuda_devices_active  = cuda_devices_active;
}

static void backend_ctx_devices_init_hip (hashcat_ctx_t *hashcat_ctx, int *virthost, int *virthost_finder, int *backend_devices_idx, int *bridge_link_device)
{
  #if defined (__linux__)
  const folder_config_t *folder_config = hashcat_ctx->folder_config;
  #endif
  const bridge_ctx_t    *bridge_ctx    = hashcat_ctx->bridge_ctx;
        backend_ctx_t   *backend_ctx   = hashcat_ctx->backend_ctx;
        user_options_t  *user_options  = hashcat_ctx->user_options;

  hc_device_param_t     *devices_param = backend_ctx->devices_param;

  bool is_virtualized = ((user_options->backend_devices_virtmulti > 1) || (bridge_ctx->enabled == true)) ? true : false;

  int virtmulti = (bridge_ctx->enabled == true) ? bridge_ctx->get_unit_count (hashcat_ctx, bridge_ctx->platform_context) : (int) user_options->backend_devices_virtmulti;

  int hip_devices_cnt    = 0;
  int hip_devices_active = 0;

  if (backend_ctx->hip)
  {
    // device count

    if (hc_hipDeviceGetCount (hashcat_ctx, &hip_devices_cnt) == -1)
    {
      hip_close (hashcat_ctx);
    }

    // the machine as it is, recorded before the block below rewrites the count for virtualization

    for (int i = 0; i < hip_devices_cnt; i++) backend_ctx_physical_device_add (backend_ctx, CL_DEVICE_TYPE_GPU);

    if (is_virtualized == true)
    {
      if ((*virthost == -1) && (*virthost_finder <= hip_devices_cnt))
      {
        hip_devices_cnt = virtmulti;

        *virthost = *virthost_finder - 1;
      }
      else
      {
        *virthost_finder -= hip_devices_cnt;

        hip_devices_cnt = 0;
      }
    }

    backend_ctx->hip_devices_cnt = hip_devices_cnt;

    // device specific

    for (int hip_devices_idx = 0; hip_devices_idx < hip_devices_cnt; hip_devices_idx++, (*backend_devices_idx)++)
    {
      const u32 device_id = *backend_devices_idx;

      const u32 hip_devices_idx_real = (is_virtualized == true) ? *virthost : hip_devices_idx;

      hc_device_param_t *device_param = &devices_param[*backend_devices_idx];

      device_param->device_id = device_id;

      // see the note on the unit index in the cuda path

      if (is_virtualized == true)
      {
        device_param->bridge_link_device = hip_devices_idx;
        device_param->is_virtual         = (hip_devices_idx > 0);
      }

      backend_ctx->backend_device_from_hip[hip_devices_idx] = *backend_devices_idx;

      hipDevice_t hip_device;

      if (hc_hipDeviceGet (hashcat_ctx, &hip_device, hip_devices_idx_real) == -1)
      {
        device_skip (device_param, "hipDeviceGet() failed");

        continue;
      }

      device_param->hip_device = hip_device;

      device_param->is_cuda   = false;
      device_param->is_hip    = true;
      device_param->is_metal  = false;
      device_param->is_opencl = false;

      device_param->use_opencl12 = false;
      device_param->use_opencl20 = false;
      device_param->use_opencl30 = false;

      // device_name

      char *device_name = (char *) hcmalloc (HCBUFSIZ_TINY);

      if (hc_hipDeviceGetName (hashcat_ctx, device_name, HCBUFSIZ_TINY, hip_device) == -1)
      {
        device_skip (device_param, "hipDeviceGetName() failed");

        hcfree (device_name);

        continue;
      }

      device_param->device_name = device_name;

      hc_string_trim_leading (device_name);

      hc_string_trim_trailing (device_name);

      // unified memory

      int device_host_unified_memory = 0;

      if (hc_hipDeviceGetAttribute (hashcat_ctx, &device_host_unified_memory, hipDeviceAttributeIntegrated, hip_device) == -1)
      {
        device_skip (device_param, "hipDeviceGetAttribute() failed");

        continue;
      }

      device_param->device_host_unified_memory = device_host_unified_memory;

      // device_processors

      int device_processors = 0;

      if (hc_hipDeviceGetAttribute (hashcat_ctx, &device_processors, hipDeviceAttributeMultiprocessorCount, hip_device) == -1)
      {
        device_skip (device_param, "hipDeviceGetAttribute() failed");

        continue;
      }

      device_param->device_processors = device_processors;

      // device_processor_threads

      int device_processor_threads = 0;

      if (hc_hipDeviceGetAttribute (hashcat_ctx, &device_processor_threads, hipDeviceAttributeMaxThreadsPerMultiProcessor, hip_device) == -1) device_processor_threads = 0;

      device_param->device_processor_threads = device_processor_threads;

      // device_cache_size

      int device_cache_size = 0;

      if (hc_hipDeviceGetAttribute (hashcat_ctx, &device_cache_size, hipDeviceAttributeL2CacheSize, hip_device) == -1) device_cache_size = 0;

      device_param->device_cache_size = (u64) device_cache_size;

      // As on the CUDA path: the figure a build decision may rest on, with its provenance.

      if (device_cache_size > 0)
      {
        device_param->device_l2_cache_size   = (u64) device_cache_size;
        device_param->device_l2_cache_source = L2_SOURCE_RUNTIME;
      }

      // We have 32 threads now
      //if ((device_param->device_processors == 1) && (device_param->device_host_unified_memory == 1))
      //{
        // APUs return some weird numbers. These values seem more appropriate (from rocminfo)
        //Compute Unit:            2
        //SIMDs per CU:            2
        //Wavefront Size:          32(0x20)
        //Max Waves Per CU:        32(0x20)

      //  device_param->device_processors = 2 * 32;
      //}

      // device_global_mem, device_maxmem_alloc, device_available_mem

      size_t bytes = 0;

      if (hc_hipDeviceTotalMem (hashcat_ctx, &bytes, hip_device) == -1)
      {
        device_skip (device_param, "hipDeviceTotalMem() failed");

        continue;
      }

      device_param->device_global_mem = (u64) bytes;

      device_param->device_maxmem_alloc = (u64) bytes;

      device_param->device_available_mem = 0;

      // warp size

      int hip_warp_size = 0;

      if (hc_hipDeviceGetAttribute (hashcat_ctx, &hip_warp_size, hipDeviceAttributeWarpSize, hip_device) == -1)
      {
        device_skip (device_param, "hipDeviceGetAttribute() failed");

        continue;
      }

      device_param->hip_warp_size = hip_warp_size;

      // gcnArchName

      hipDeviceProp_t prop;

      if (hc_hipGetDeviceProperties (hashcat_ctx, &prop, hip_device) == -1)
      {
        device_skip (device_param, "hipGetDeviceProperties() failed");

        continue;
      }

      device_param->gcnArchName = strdup (prop.gcnArchName);

      // to recheck: -b -m 1000 is enough

      #if defined (_WIN) || defined (__CYGWIN__)
      int gcnarch = 0;

      bool gcnskip = false;

      if (sscanf (device_param->gcnArchName, "gfx%d", &gcnarch) == 1)
      {
        if (gcnarch < 1000) gcnskip = true;
      }
      else
      {
        gcnskip = true;
      }

      if ((user_options->force == false) && (gcnskip == true))
      {
        event_log_error (hashcat_ctx, "* Device #%u: This HIP version does not support this device on Windows. Falling back to OpenCL. Use --force to override.", device_id + 1);

        device_skip (device_param, "unsupported by this HIP version on Windows");
      }
      #endif

      // regsPerBlock

      if (hc_hipGetDeviceProperties (hashcat_ctx, &prop, hip_device) == -1)
      {
        device_skip (device_param, "hipGetDeviceProperties() failed");

        continue;
      }

      device_param->regsPerBlock = prop.regsPerBlock;

      // sm_minor, sm_major

      int sm_major = 0;
      int sm_minor = 0;

      if (hc_hipDeviceGetAttribute (hashcat_ctx, &sm_major, hipDeviceAttributeComputeCapabilityMajor, hip_device) == -1)
      {
        device_skip (device_param, "hipDeviceGetAttribute() failed");

        continue;
      }

      if (hc_hipDeviceGetAttribute (hashcat_ctx, &sm_minor, hipDeviceAttributeComputeCapabilityMinor, hip_device) == -1)
      {
        device_skip (device_param, "hipDeviceGetAttribute() failed");

        continue;
      }

      device_param->sm_major = sm_major;
      device_param->sm_minor = sm_minor;

      // device_maxworkgroup_size

      int device_maxworkgroup_size = 0;

      if (hc_hipDeviceGetAttribute (hashcat_ctx, &device_maxworkgroup_size, hipDeviceAttributeMaxThreadsPerBlock, hip_device) == -1)
      {
        device_skip (device_param, "hipDeviceGetAttribute() failed");

        continue;
      }

      device_param->device_maxworkgroup_size = device_maxworkgroup_size;

      // max_clock_frequency

      int device_maxclock_frequency = 0;

      if (hc_hipDeviceGetAttribute (hashcat_ctx, &device_maxclock_frequency, hipDeviceAttributeClockRate, hip_device) == -1)
      {
        device_skip (device_param, "hipDeviceGetAttribute() failed");

        continue;
      }

      device_param->device_maxclock_frequency = device_maxclock_frequency / 1000;

      // pcie_bus, pcie_device, pcie_function

      int pci_domain_id_nv  = 0;
      int pci_bus_id_nv     = 0;
      int pci_slot_id_nv    = 0;

      // Not supported by HIP
      //if (hc_hipDeviceGetAttribute (hashcat_ctx, &pci_domain_id_nv, hipDeviceAttributePciDomainID, hip_device) == -1)
      //{
      //  device_param->skipped = true;
      //
      //  continue;
      //}

      if (hc_hipDeviceGetAttribute (hashcat_ctx, &pci_bus_id_nv, hipDeviceAttributePciBusId, hip_device) == -1)
      {
        device_skip (device_param, "hipDeviceGetAttribute() failed");

        continue;
      }

      if (hc_hipDeviceGetAttribute (hashcat_ctx, &pci_slot_id_nv, hipDeviceAttributePciDeviceId, hip_device) == -1)
      {
        device_skip (device_param, "hipDeviceGetAttribute() failed");

        continue;
      }

      device_param->pcie_domain   = (u8) (pci_domain_id_nv);
      device_param->pcie_bus      = (u8) (pci_bus_id_nv);

      device_param->pcie_device   = (u8) (pci_slot_id_nv >> 3);
      device_param->pcie_function = (u8) (pci_slot_id_nv & 7);

      // kernel_exec_timeout

      int kernel_exec_timeout = 0;

      if (hc_hipDeviceGetAttribute (hashcat_ctx, &kernel_exec_timeout, hipDeviceAttributeKernelExecTimeout, hip_device) == -1)
      {
        device_skip (device_param, "hipDeviceGetAttribute() failed");

        continue;
      }

      device_param->kernel_exec_timeout = kernel_exec_timeout;

      // warp size

      int warp_size = 0;

      if (hc_hipDeviceGetAttribute (hashcat_ctx, &warp_size, hipDeviceAttributeWarpSize, hip_device) == -1)
      {
        device_skip (device_param, "hipDeviceGetAttribute() failed");

        continue;
      }

      device_param->device_preferred_wgs_multiple = warp_size;

      // max_shared_memory_per_block

      int max_shared_memory_per_block = 0;

      if (hc_hipDeviceGetAttribute (hashcat_ctx, &max_shared_memory_per_block, hipDeviceAttributeMaxSharedMemoryPerBlock, hip_device) == -1)
      {
        device_skip (device_param, "hipDeviceGetAttribute() failed");

        continue;
      }

      if (max_shared_memory_per_block < 32768)
      {
        event_log_error (hashcat_ctx, "* Device #%u: This device's shared buffer size is too small.", device_id + 1);

        device_skip (device_param, "shared memory below 32768 bytes");
      }

      device_param->device_local_mem_size = max_shared_memory_per_block;

      // device_max_constant_buffer_size

      int device_max_constant_buffer_size = 0;

      if (hc_hipDeviceGetAttribute (hashcat_ctx, &device_max_constant_buffer_size, hipDeviceAttributeTotalConstantMemory, hip_device) == -1)
      {
        device_skip (device_param, "hipDeviceGetAttribute() failed");

        continue;
      }

      // TODO: broken on HIP?

      device_max_constant_buffer_size = 65536;

      if (device_max_constant_buffer_size < 65536)
      {
        event_log_error (hashcat_ctx, "* Device #%u: This device's local mem size is too small.", device_id + 1);

        device_skip (device_param, "constant memory below 65536 bytes");
      }

      // some attributes have to be hardcoded values because they are used for instance in the build options

      device_param->device_local_mem_type     = CL_LOCAL;
      device_param->opencl_device_type        = CL_DEVICE_TYPE_GPU;
      device_param->opencl_device_vendor_id   = VENDOR_ID_AMD_USE_HIP;
      device_param->opencl_platform_vendor_id = VENDOR_ID_AMD_USE_HIP;

      // or in the cached kernel checksum

      device_param->opencl_device_version     = "";
      device_param->opencl_driver_version     = "";

      // or just to make sure they are not NULL

      device_param->opencl_device_vendor     = "";
      device_param->opencl_device_c_version  = "";

      // skipped

      if (backend_ctx->backend_devices_filter[device_id] == 1)
      {
        device_skip (device_param, NULL);
      }

      #if !defined (__APPLE__)
      if ((backend_ctx->opencl_device_types_filter & CL_DEVICE_TYPE_GPU) == 0)
      {
        device_skip (device_param, NULL);
      }
      #endif

      if ((device_param->opencl_platform_vendor_id == VENDOR_ID_AMD_USE_HIP) && (device_param->opencl_device_vendor_id == VENDOR_ID_AMD_USE_HIP))
      {
         backend_ctx->need_adl = true;

         #if defined (__linux__)
         backend_ctx->need_sysfs_amdgpu = true;
         #endif
      }

      // common driver check

      if (device_param->skipped == false)
      {
        if ((user_options->force == false) && (user_options->backend_info == 0))
        {
          // CUDA does not support query nvidia driver version, therefore no driver checks here
          // IF needed, could be retrieved using nvmlSystemGetDriverVersion()

          if (device_param->sm_major < 5)
          {
            if (user_options->quiet == false)
            {
              event_log_warning (hashcat_ctx, "* Device #%u: This hardware has outdated CUDA compute capability (%u.%u).", device_id + 1, device_param->sm_major, device_param->sm_minor);
              event_log_warning (hashcat_ctx, "             For modern OpenCL performance, upgrade to hardware that supports");
              event_log_warning (hashcat_ctx, "             CUDA compute capability version 5.0 (Maxwell) or higher.");
            }
          }

          // if (device_param->kernel_exec_timeout != 0)
          // {
          //   if ((user_options->quiet == false) && (is_virtualized == false))
          //   {
          //     event_log_advice (hashcat_ctx, "* Device #%u: WARNING! Kernel exec timeout is not disabled.", device_id + 1);
          //     event_log_advice (hashcat_ctx, "             This may cause \"CL_OUT_OF_RESOURCES\" or related errors.");
          //     event_log_advice (hashcat_ctx, "             To disable the timeout, see: https://hashcat.net/q/timeoutpatch");
          //   }
          // }
        }

        // activate device moved below, at end
      }

      // instruction set

      device_param->has_add   = false;
      device_param->has_addc  = false;
      device_param->has_sub   = false;
      device_param->has_subc  = false;
      device_param->has_bfe   = false;
      device_param->has_lop3  = false;
      device_param->has_shfw  = true; // always reports false : prop.arch.hasFunnelShift;

      // one-time init hip context
      //
      // the device has to be selected first. hipSetDeviceFlags applies to whichever device is
      // current, so setting the flag before selecting one leaves every device after the first on
      // the default schedule, which spins.

      if (hc_hipSetDevice (hashcat_ctx, device_param->hip_device) == -1)
      {
        device_skip (device_param, "hipSetDevice() failed");

        continue;
      }

      if (hc_hipSetDeviceFlags (hashcat_ctx, hipDeviceScheduleBlockingSync) == -1)
      {
        device_skip (device_param, "hipSetDeviceFlags() failed");

        continue;
      }

      // device_available_mem

      size_t free  = 0;
      size_t total = 0;

      if (hc_hipMemGetInfo (hashcat_ctx, &free, &total) == -1)
      {
        device_skip (device_param, "hipMemGetInfo() failed");

        continue;
      }

      device_param->device_available_mem = (u64) free;

      device_param->device_available_mem_source = MEM_SOURCE_RUNTIME;

      #if defined (__linux__)
      if (strchr (folder_config->cpath_real, ' ') != NULL)
      {
        if (user_options->force == false)
        {
          event_log_error (hashcat_ctx, "* Device #%u: Unusable HIP include-path! (spaces detected)", device_id + 1);

          if (user_options->quiet == false)
          {
            event_log_warning (hashcat_ctx, "Consider moving hashcat to a path with no spaces.");
            event_log_warning (hashcat_ctx, "You can use --force to override, but do not report related errors.");
            event_log_warning (hashcat_ctx, NULL);
          }

          device_skip (device_param, "unsupported driver, --force overrides");

          continue;
        }
      }
      #endif

      /**
       * activate device
       */

      if (device_param->skipped == false)
      {
        if (is_virtualized == false) device_param->bridge_link_device = (*bridge_link_device)++;

        hip_devices_active++;
      }
    }
  }

  backend_ctx->hip_devices_cnt     = hip_devices_cnt;
  backend_ctx->hip_devices_active  = hip_devices_active;
}

static void backend_ctx_devices_init_metal (hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED int *virthost, MAYBE_UNUSED int *virthost_finder, MAYBE_UNUSED int *backend_devices_idx, MAYBE_UNUSED int *bridge_link_device)
{
  backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  int metal_devices_cnt    = 0;
  int metal_devices_active = 0;

  #if defined (__APPLE__)
  const bridge_ctx_t    *bridge_ctx    = hashcat_ctx->bridge_ctx;
        user_options_t  *user_options  = hashcat_ctx->user_options;

  hc_device_param_t     *devices_param = backend_ctx->devices_param;

  bool is_virtualized = ((user_options->backend_devices_virtmulti > 1) || (bridge_ctx->enabled == true)) ? true : false;

  int virtmulti = (bridge_ctx->enabled == true) ? bridge_ctx->get_unit_count (hashcat_ctx, bridge_ctx->platform_context) : (int) user_options->backend_devices_virtmulti;

  if (backend_ctx->mtl)
  {
    // device count

    if (hc_mtlDeviceGetCount (hashcat_ctx, &metal_devices_cnt) == -1)
    {
      mtl_close (hashcat_ctx);
    }

    // the machine as it is, recorded before the block below rewrites the count for virtualization

    for (int i = 0; i < metal_devices_cnt; i++) backend_ctx_physical_device_add (backend_ctx, CL_DEVICE_TYPE_GPU);

    if (is_virtualized == true)
    {
      if ((*virthost == -1) && (*virthost_finder <= metal_devices_cnt))
      {
        metal_devices_cnt = virtmulti;

        *virthost = *virthost_finder - 1;
      }
      else
      {
        *virthost_finder -= metal_devices_cnt;

        metal_devices_cnt = 0;
      }
    }

    backend_ctx->metal_devices_cnt = metal_devices_cnt;

    // device specific

    for (int metal_devices_idx = 0; metal_devices_idx < metal_devices_cnt; metal_devices_idx++, (*backend_devices_idx)++)
    {
      const u32 device_id = *backend_devices_idx;

      const u32 metal_devices_idx_real = (is_virtualized == true) ? *virthost : metal_devices_idx;

      hc_device_param_t *device_param = &devices_param[*backend_devices_idx];

      device_param->device_id = device_id;

      // see the note on the unit index in the cuda path

      if (is_virtualized == true)
      {
        device_param->bridge_link_device = metal_devices_idx;
        device_param->is_virtual         = (metal_devices_idx > 0);
      }

      backend_ctx->backend_device_from_metal[metal_devices_idx] = *backend_devices_idx;

      mtl_device_id metal_device = NULL;

      if (hc_mtlDeviceGet (hashcat_ctx, &metal_device, metal_devices_idx_real) == -1)
      {
        device_skip (device_param, "mtlDeviceGet() failed");

        continue;
      }

      device_param->metal_device = metal_device;

      device_param->is_cuda   = false;
      device_param->is_hip    = false;
      device_param->is_metal  = true;
      device_param->is_opencl = false;

      device_param->use_opencl12 = false;
      device_param->use_opencl20 = false;
      device_param->use_opencl30 = false;

      device_param->is_apple_silicon = is_apple_silicon ();

      // some attributes have to be hardcoded values because they are used for instance in the build options

      device_param->device_local_mem_type     = CL_LOCAL;
      device_param->opencl_device_type        = CL_DEVICE_TYPE_GPU;
      device_param->opencl_device_vendor_id   = VENDOR_ID_APPLE;
      device_param->opencl_platform_vendor_id = VENDOR_ID_APPLE;

      // or in the cached kernel checksum

      device_param->opencl_device_version     = "";
      device_param->opencl_driver_version     = "";

      // This is one of four fields freed together behind is_opencl, which a Metal device is not.
      // The other three are literals here, and this was the only one of them that allocated.

      // or just to make sure they are not NULL

      device_param->opencl_device_vendor     = "Apple";
      device_param->opencl_device_c_version  = "";

      // device_name

      char *device_name = (char *) hcmalloc (HCBUFSIZ_TINY);

      if (hc_mtlDeviceGetName (hashcat_ctx, device_name, HCBUFSIZ_TINY, metal_device) == -1)
      {
        device_skip (device_param, "mtlDeviceGetName() failed");

        hcfree (device_name);

        continue;
      }

      device_param->device_name = device_name;

      hc_string_trim_leading (device_name);

      hc_string_trim_trailing (device_name);

      // device_processors

      int device_processors = 0;

      if (hc_mtlDeviceGetAttribute (hashcat_ctx, &device_processors, MTL_DEVICE_ATTRIBUTE_MULTIPROCESSOR_COUNT, metal_device) == -1)
      {
        device_skip (device_param, "mtlDeviceGetAttribute() failed");

        continue;
      }

      // this is a hack for sure, but what can we do if they report just 1.
      // But 8 is a number that is pretty good since most real values are divisible by 8.
      if (device_processors == 1) device_processors = 8;

      device_param->device_processors = device_processors;

      // device_host_unified_memory

      int device_host_unified_memory = 0;

      if (hc_mtlDeviceGetAttribute (hashcat_ctx, &device_host_unified_memory, MTL_DEVICE_ATTRIBUTE_UNIFIED_MEMORY, metal_device) == -1)
      {
        device_skip (device_param, "mtlDeviceGetAttribute() failed");

        continue;
      }

      device_param->device_host_unified_memory = device_host_unified_memory;

      // metal_version

      int metal_version = 0;

      if (hc_mtlDeviceGetAttribute (hashcat_ctx, &metal_version, MTL_DEVICE_ATTRIBUTE_METAL_VERSION, metal_device) == -1)
      {
        device_skip (device_param, "mtlDeviceGetAttribute() failed");

        continue;
      }

      device_param->metal_version = metal_version;

      // device_global_mem, device_available_mem

      size_t bytes = 0;

      if (hc_mtlDeviceTotalMem (hashcat_ctx, &bytes, metal_device) == -1)
      {
        device_skip (device_param, "mtlDeviceTotalMem() failed");

        continue;
      }

      device_param->device_global_mem = (u64) bytes;

      device_param->device_available_mem = 0;

      // device_maxmem_alloc

      size_t device_maxmem_alloc = 0;

      if (hc_mtlDeviceMaxMemAlloc (hashcat_ctx, &device_maxmem_alloc, metal_device) == -1)
      {
        device_skip (device_param, "mtlDeviceMaxMemAlloc() failed");

        continue;
      }

      device_param->device_maxmem_alloc = device_maxmem_alloc;

      if (device_host_unified_memory == 1) device_param->device_maxmem_alloc /= 2;

      // warp size

      int metal_warp_size = 0;

      if (hc_mtlDeviceGetAttribute (hashcat_ctx, &metal_warp_size, MTL_DEVICE_ATTRIBUTE_WARP_SIZE, metal_device) == -1)
      {
        device_skip (device_param, "mtlDeviceGetAttribute() failed");

        continue;
      }

      device_param->metal_warp_size = metal_warp_size;

      // device_maxworkgroup_size

      int device_maxworkgroup_size = 0;

      if (hc_mtlDeviceGetAttribute (hashcat_ctx, &device_maxworkgroup_size, MTL_DEVICE_ATTRIBUTE_MAX_THREADS_PER_BLOCK, metal_device) == -1)
      {
        device_skip (device_param, "mtlDeviceGetAttribute() failed");

        continue;
      }

      device_param->device_maxworkgroup_size = device_maxworkgroup_size;

      // max_clock_frequency

      int device_maxclock_frequency = 0;

      if (hc_mtlDeviceGetAttribute (hashcat_ctx, &device_maxclock_frequency, MTL_DEVICE_ATTRIBUTE_CLOCK_RATE, metal_device) == -1)
      {
        device_skip (device_param, "mtlDeviceGetAttribute() failed");

        continue;
      }

      device_param->device_maxclock_frequency = device_maxclock_frequency / 1000;

      // pcie_bus, pcie_device, pcie_function

      device_param->pcie_domain   = 0;
      device_param->pcie_bus      = 0;
      device_param->pcie_device   = 0;
      device_param->pcie_function = 0;

      int device_physical_location = 0;

      if (hc_mtlDeviceGetAttribute (hashcat_ctx, &device_physical_location, MTL_DEVICE_ATTRIBUTE_PHYSICAL_LOCATION, metal_device) == -1)
      {
        device_skip (device_param, "mtlDeviceGetAttribute() failed");

        continue;
      }

      device_param->device_physical_location = device_physical_location;

      int device_location_number = 0;

      if (hc_mtlDeviceGetAttribute (hashcat_ctx, &device_location_number, MTL_DEVICE_ATTRIBUTE_LOCATION_NUMBER, metal_device) == -1)
      {
        device_skip (device_param, "mtlDeviceGetAttribute() failed");

        continue;
      }

      device_param->device_location_number = device_location_number;

      int device_max_transfer_rate = 0;

      if (hc_mtlDeviceGetAttribute (hashcat_ctx, &device_max_transfer_rate, MTL_DEVICE_ATTRIBUTE_MAX_TRANSFER_RATE, metal_device) == -1)
      {
        device_skip (device_param, "mtlDeviceGetAttribute() failed");

        continue;
      }

      device_param->device_max_transfer_rate = device_max_transfer_rate;

      int device_registryID = 0;

      if (hc_mtlDeviceGetAttribute (hashcat_ctx, &device_registryID, MTL_DEVICE_ATTRIBUTE_REGISTRY_ID, metal_device) == -1)
      {
        device_skip (device_param, "mtlDeviceGetAttribute() failed");

        continue;
      }

      device_param->device_registryID = device_registryID;

      // kernel_exec_timeout

      device_param->kernel_exec_timeout = 0;

      // wgs_multiple

      device_param->device_preferred_wgs_multiple = metal_warp_size;

      // max_shared_memory_per_block

      int max_shared_memory_per_block = 0;

      if (hc_mtlDeviceGetAttribute (hashcat_ctx, &max_shared_memory_per_block, MTL_DEVICE_ATTRIBUTE_MAX_SHARED_MEMORY_PER_BLOCK, metal_device) == -1)
      {
        device_skip (device_param, "mtlDeviceGetAttribute() failed");

        continue;
      }

      if (max_shared_memory_per_block < 32768)
      {
        event_log_error (hashcat_ctx, "* Device #%u: This device's shared buffer size is too small.", device_id + 1);

        device_skip (device_param, "shared memory below 32768 bytes");
      }

      device_param->device_local_mem_size = max_shared_memory_per_block;

      // no device_max_constant_buffer_size on Metal

      // gpu properties

      int device_is_headless = 0;

      if (hc_mtlDeviceGetAttribute (hashcat_ctx, &device_is_headless, MTL_DEVICE_ATTRIBUTE_HEADLESS, metal_device) == -1)
      {
        device_skip (device_param, "mtlDeviceGetAttribute() failed");

        continue;
      }

      device_param->device_is_headless = device_is_headless;

      int device_is_low_power = 0;

      if (hc_mtlDeviceGetAttribute (hashcat_ctx, &device_is_low_power, MTL_DEVICE_ATTRIBUTE_LOW_POWER, metal_device) == -1)
      {
        device_skip (device_param, "mtlDeviceGetAttribute() failed");

        continue;
      }

      device_param->device_is_low_power = device_is_low_power;

      int device_is_removable = 0;

      if (hc_mtlDeviceGetAttribute (hashcat_ctx, &device_is_removable, MTL_DEVICE_ATTRIBUTE_REMOVABLE, metal_device) == -1)
      {
        device_skip (device_param, "mtlDeviceGetAttribute() failed");

        continue;
      }

      device_param->device_is_removable = device_is_removable;

      // skipped

      if (backend_ctx->backend_devices_filter[device_id] == 1)
      {
        device_skip (device_param, NULL);
      }

      if ((backend_ctx->opencl_device_types_filter & CL_DEVICE_TYPE_GPU) == 0)
      {
        device_skip (device_param, NULL);
      }

      if ((device_param->opencl_platform_vendor_id == VENDOR_ID_APPLE) && (device_param->opencl_device_vendor_id == VENDOR_ID_APPLE))
      {
        backend_ctx->need_iokit = true;
      }

      // common driver check
      /*
      if (device_param->skipped == false)
      {
        if ((user_options->force == false) && (user_options->backend_info == 0))
        {
        }

        // activate device moved below, at end
      }*/

      // instruction set

      device_param->has_add   = false;
      device_param->has_addc  = false;
      device_param->has_sub   = false;
      device_param->has_subc  = false;
      device_param->has_bfe   = false;
      device_param->has_lop3  = false;
      device_param->has_shfw  = false;

      // check if we need skip device

      if (device_param->device_processors == 1) device_skip (device_param, "only one compute unit");

      /**
       * activate device
       */

      if (device_param->skipped == false)
      {
        if (is_virtualized == false) device_param->bridge_link_device = (*bridge_link_device)++;

        metal_devices_active++;
      }
    }
  }
  #endif // __APPLE__

  backend_ctx->metal_devices_cnt     = metal_devices_cnt;
  backend_ctx->metal_devices_active  = metal_devices_active;
}

static void backend_ctx_devices_init_opencl (hashcat_ctx_t *hashcat_ctx, int *virthost, int *virthost_finder, int *backend_devices_idx, int *bridge_link_device)
{
  #if defined (__linux__)
  const folder_config_t *folder_config = hashcat_ctx->folder_config;
  #endif

  const bridge_ctx_t    *bridge_ctx    = hashcat_ctx->bridge_ctx;
        backend_ctx_t   *backend_ctx   = hashcat_ctx->backend_ctx;
        user_options_t  *user_options  = hashcat_ctx->user_options;

  hc_device_param_t     *devices_param = backend_ctx->devices_param;

  bool is_virtualized = ((user_options->backend_devices_virtmulti > 1) || (bridge_ctx->enabled == true)) ? true : false;

  int virtmulti = (bridge_ctx->enabled == true) ? bridge_ctx->get_unit_count (hashcat_ctx, bridge_ctx->platform_context) : (int) user_options->backend_devices_virtmulti;

  int opencl_devices_cnt    = 0;
  int opencl_devices_active = 0;

  if (backend_ctx->ocl)
  {
    /**
     * OpenCL devices: simply push all devices from all platforms into the same device array
     */

    cl_uint         opencl_platforms_cnt         = backend_ctx->opencl_platforms_cnt;
    cl_device_id  **opencl_platforms_devices     = backend_ctx->opencl_platforms_devices;
    cl_uint        *opencl_platforms_devices_cnt = backend_ctx->opencl_platforms_devices_cnt;
    cl_uint        *opencl_platforms_vendor_id   = backend_ctx->opencl_platforms_vendor_id;
    char          **opencl_platforms_version     = backend_ctx->opencl_platforms_version;

    for (u32 opencl_platforms_idx = 0; opencl_platforms_idx < opencl_platforms_cnt; opencl_platforms_idx++)
    {
      cl_device_id   *opencl_platform_devices     = opencl_platforms_devices[opencl_platforms_idx];
      cl_uint         opencl_platform_devices_cnt = opencl_platforms_devices_cnt[opencl_platforms_idx];
      cl_uint         opencl_platform_vendor_id   = opencl_platforms_vendor_id[opencl_platforms_idx];
      char           *opencl_platform_version     = opencl_platforms_version[opencl_platforms_idx];

      // the machine as it is, recorded before the block below rewrites this platform's count for
      // virtualization. A device whose type cannot be read is still counted, because dropping it
      // would shift every device number after it away from what -I and -d call the same device

      for (u32 i = 0; i < opencl_platform_devices_cnt; i++)
      {
        cl_device_type opencl_device_type = 0;

        hc_clGetDeviceInfo (hashcat_ctx, opencl_platform_devices[i], CL_DEVICE_TYPE, sizeof (opencl_device_type), &opencl_device_type, NULL);

        backend_ctx_physical_device_add (backend_ctx, opencl_device_type);
      }

      if (is_virtualized == true)
      {
        if ((*virthost == -1) && (*virthost_finder <= (int) opencl_platform_devices_cnt))
        {
          opencl_platform_devices_cnt = virtmulti;

          *virthost = *virthost_finder - 1;
        }
        else
        {
          *virthost_finder -= (int) opencl_platform_devices_cnt;

          opencl_platform_devices_cnt = 0;
        }

        opencl_platforms_devices_cnt[opencl_platforms_idx] = opencl_platform_devices_cnt;
      }

      for (u32 opencl_platform_devices_idx = 0; opencl_platform_devices_idx < opencl_platform_devices_cnt; opencl_platform_devices_idx++, (*backend_devices_idx)++, opencl_devices_cnt++)
      {
        const u32 device_id = *backend_devices_idx;

        hc_device_param_t *device_param = &devices_param[device_id];

        device_param->device_id = device_id;

        // see the note on the unit index in the cuda path

        if (is_virtualized == true)
        {
          device_param->bridge_link_device = (int) opencl_platform_devices_idx;
          device_param->is_virtual         = (opencl_platform_devices_idx > 0);
        }

        backend_ctx->backend_device_from_opencl[opencl_devices_cnt] = *backend_devices_idx;

        backend_ctx->backend_device_from_opencl_platform[opencl_platforms_idx][opencl_platform_devices_idx] = *backend_devices_idx;

        device_param->opencl_platform_vendor_id = opencl_platform_vendor_id;

        device_param->opencl_device = opencl_platform_devices[(is_virtualized == true) ? *virthost : (int) opencl_platform_devices_idx];

        //device_param->opencl_platform = opencl_platform;

        device_param->is_cuda   = false;
        device_param->is_hip    = false;
        device_param->is_metal  = false;
        device_param->is_opencl = true;

        // store opencl platform i

        device_param->opencl_platform_id = opencl_platforms_idx;

        // check OpenCL version
        //
        // note: the actual flag derivation happens further below, once the
        // per-device CL_DEVICE_VERSION has been queried. the platform version
        // is not a reliable source since a single OpenCL platform can expose
        // devices that individually support a lower OpenCL version than the
        // platform as a whole (for example remote/heterogeneous platforms)

        device_param->use_opencl12 = false;
        device_param->use_opencl20 = false;
        device_param->use_opencl30 = false;

        size_t param_value_size = 0;

        // opencl_device_type

        cl_device_type opencl_device_type;

        if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_TYPE, sizeof (opencl_device_type), &opencl_device_type, NULL) == -1)
        {
          device_skip (device_param, "clGetDeviceInfo() failed");

          continue;
        }

        opencl_device_type &= ~CL_DEVICE_TYPE_DEFAULT;

        device_param->opencl_device_type = opencl_device_type;

        // device_name

        // try CL_DEVICE_BOARD_NAME_AMD first, if it fails fall back to CL_DEVICE_NAME
        // since AMD ROCm does not identify itself at this stage we simply check for return code from clGetDeviceInfo()

        cl_int rc_board_name_amd = CL_INVALID_VALUE;

        if (device_param->opencl_device_type & CL_DEVICE_TYPE_GPU)
        {
          //backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

          OCL_PTR *ocl = (OCL_PTR *) backend_ctx->ocl;

          rc_board_name_amd = ocl->clGetDeviceInfo (device_param->opencl_device, CL_DEVICE_BOARD_NAME_AMD, 0, NULL, NULL);
        }

        if (rc_board_name_amd == CL_SUCCESS)
        {
          if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_BOARD_NAME_AMD, 0, NULL, &param_value_size) == -1)
          {
            device_skip (device_param, "clGetDeviceInfo() failed");

            continue;
          }

          char *device_name = (char *) hcmalloc (param_value_size);

          if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_BOARD_NAME_AMD, param_value_size, device_name, NULL) == -1)
          {
            device_skip (device_param, "clGetDeviceInfo() failed");

            hcfree (device_name);

            continue;
          }

          device_param->device_name = device_name;
        }
        else
        {
          if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_NAME, 0, NULL, &param_value_size) == -1)
          {
            device_skip (device_param, "clGetDeviceInfo() failed");

            continue;
          }

          char *device_name = (char *) hcmalloc (param_value_size);

          if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_NAME, param_value_size, device_name, NULL) == -1)
          {
            device_skip (device_param, "clGetDeviceInfo() failed");

            hcfree (device_name);

            continue;
          }

          device_param->device_name = device_name;
        }

        hc_string_trim_leading (device_param->device_name);

        hc_string_trim_trailing (device_param->device_name);

        // device_vendor

        if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_VENDOR, 0, NULL, &param_value_size) == -1)
        {
          device_skip (device_param, "clGetDeviceInfo() failed");

          continue;
        }

        char *opencl_device_vendor = (char *) hcmalloc (param_value_size);

        if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_VENDOR, param_value_size, opencl_device_vendor, NULL) == -1)
        {
          device_skip (device_param, "clGetDeviceInfo() failed");

          hcfree (opencl_device_vendor);

          continue;
        }

        device_param->opencl_device_vendor = opencl_device_vendor;

        cl_uint opencl_device_vendor_id = 0;

        if (strcmp (opencl_device_vendor, CL_VENDOR_AMD1) == 0)
        {
          opencl_device_vendor_id = VENDOR_ID_AMD;
        }
        else if (strcmp (opencl_device_vendor, CL_VENDOR_AMD2) == 0)
        {
          opencl_device_vendor_id = VENDOR_ID_AMD;
        }
        else if (strcmp (opencl_device_vendor, CL_VENDOR_AMD_USE_INTEL) == 0)
        {
          opencl_device_vendor_id = VENDOR_ID_AMD_USE_INTEL;
        }
        else if (strcmp (opencl_device_vendor, CL_VENDOR_APPLE) == 0)
        {
          opencl_device_vendor_id = VENDOR_ID_APPLE;
        }
        else if (strcmp (opencl_device_vendor, CL_VENDOR_APPLE_USE_AMD) == 0)
        {
          opencl_device_vendor_id = VENDOR_ID_AMD;
        }
        else if (strcmp (opencl_device_vendor, CL_VENDOR_APPLE_USE_NV) == 0)
        {
          opencl_device_vendor_id = VENDOR_ID_NV;
        }
        else if (strcmp (opencl_device_vendor, CL_VENDOR_APPLE_USE_INTEL) == 0)
        {
          opencl_device_vendor_id = VENDOR_ID_INTEL_SDK;
        }
        else if (strcmp (opencl_device_vendor, CL_VENDOR_APPLE_USE_INTEL2) == 0)
        {
          opencl_device_vendor_id = VENDOR_ID_INTEL_SDK;
        }
        else if (strcmp (opencl_device_vendor, CL_VENDOR_INTEL_BEIGNET) == 0)
        {
          opencl_device_vendor_id = VENDOR_ID_INTEL_BEIGNET;
        }
        else if (strcmp (opencl_device_vendor, CL_VENDOR_INTEL_SDK) == 0)
        {
          opencl_device_vendor_id = VENDOR_ID_INTEL_SDK;
        }
        else if (strcmp (opencl_device_vendor, CL_VENDOR_MESA) == 0)
        {
          opencl_device_vendor_id = VENDOR_ID_MESA;
        }
        else if (strcmp (opencl_device_vendor, CL_VENDOR_NV) == 0)
        {
          opencl_device_vendor_id = VENDOR_ID_NV;
        }
        else if (strcmp (opencl_device_vendor, CL_VENDOR_POCL) == 0)
        {
          opencl_device_vendor_id = VENDOR_ID_POCL;
        }
        else if (strcmp (opencl_device_vendor, CL_VENDOR_MICROSOFT) == 0)
        {
          opencl_device_vendor_id = VENDOR_ID_MICROSOFT;
        }
        else
        {
          opencl_device_vendor_id = VENDOR_ID_GENERIC;
        }

        device_param->opencl_device_vendor_id = opencl_device_vendor_id;

        // device_version

        if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_VERSION, 0, NULL, &param_value_size) == -1)
        {
          device_skip (device_param, "clGetDeviceInfo() failed");

          continue;
        }

        char *opencl_device_version = (char *) hcmalloc (param_value_size);

        if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_VERSION, param_value_size, opencl_device_version, NULL) == -1)
        {
          device_skip (device_param, "clGetDeviceInfo() failed");

          hcfree (opencl_device_version);

          continue;
        }

        device_param->opencl_device_version = opencl_device_version;

        // derive the -cl-std= build option from the device's own OpenCL
        // version instead of the platform's, since a platform can expose
        // devices with a lower individually supported OpenCL version

        int opencl_version_maj = 0;
        int opencl_version_min = 0;

        if (sscanf (opencl_device_version, "OpenCL %d.%d", &opencl_version_maj, &opencl_version_min) == 2)
        {
          // These have to be exclusive.
          //
          // A platform reporting OpenCL 1.2 used to set BOTH the 1.1 and the 1.2 flag, and the build
          // option chain further down tests the 1.1 flag first, so every OpenCL 1.2 platform was
          // compiled as OpenCL C 1.1. That language version has no file scope `static`, which
          // inc_rp_common.cl uses for its lookup tables, so a rules or wordlist attack could not build
          // its amplifier kernel at all while a mask attack, which pulls in no rule code, was fine.
          //
          // It stayed hidden because the mainstream runtimes all report 2.x or 3.x and take a different
          // branch. It needs a platform that reports exactly 1.2 to appear.

          // OpenCL C 1.2 is the floor. Anything older cannot build the kernels at all, and
          // has not been able to for a long time: inc_rp_common.cl declares its lookup
          // tables as `CONSTANT_VK static` at file scope, and OpenCL C 1.1 has no file scope
          // static, so every rule or wordlist attack failed to build its amplifier kernel
          // there. Compiling such a device as CL1.1 only turns that into a confusing kernel
          // build error much later, so say so here instead.
          //
          // No runtime in use reports 1.0 or 1.1. The two that did, Beignet and Mesa, are
          // already skipped further down.

          if (opencl_version_maj == HC_MIN_OPENCL_MAJOR)
          {
            if (opencl_version_min >= HC_MIN_OPENCL_MINOR)
            {
              device_param->use_opencl12 = true;
            }
            else
            {
              event_log_error (hashcat_ctx, "* Device #%u: OpenCL %d.%d is too old, hashcat needs OpenCL 1.2 or later.", device_id + 1, opencl_version_maj, opencl_version_min);

              device_skip (device_param, "OpenCL older than 1.2");
            }
          }

          if (opencl_version_maj == 2)
          {
            device_param->use_opencl20 = true;
          }

          if (opencl_version_maj == 3)
          {
            device_param->use_opencl30 = true;
          }
        }

        // opencl_device_c_version

        if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_OPENCL_C_VERSION, 0, NULL, &param_value_size) == -1)
        {
          device_skip (device_param, "clGetDeviceInfo() failed");

          continue;
        }

        char *opencl_device_c_version = (char *) hcmalloc (param_value_size);

        if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_OPENCL_C_VERSION, param_value_size, opencl_device_c_version, NULL) == -1)
        {
          device_skip (device_param, "clGetDeviceInfo() failed");

          hcfree (opencl_device_c_version);

          continue;
        }

        device_param->opencl_device_c_version = opencl_device_c_version;

        // The platform version was already checked further up, but that is the platform, not
        // this device. OpenCL 3.0 made most of 2.x optional and lets a device advertise a
        // lower OpenCL C than its platform, so a 3.0 platform can still expose a device whose
        // OpenCL C is 1.1. That device would be handed -cl-std from the platform version and
        // fail much later in the kernel build, so ask the device directly as well.

        int device_c_version_maj = 0;
        int device_c_version_min = 0;

        if (sscanf (opencl_device_c_version, "OpenCL C %d.%d", &device_c_version_maj, &device_c_version_min) == 2)
        {
          if ((device_c_version_maj == HC_MIN_OPENCL_MAJOR) && (device_c_version_min < HC_MIN_OPENCL_MINOR))
          {
            event_log_error (hashcat_ctx, "* Device #%u: OpenCL C %d.%d is too old, hashcat needs OpenCL C 1.2 or later.", device_id + 1, device_c_version_maj, device_c_version_min);

            device_skip (device_param, "OpenCL C older than 1.2");

            continue;
          }
        }

        // device_host_unified_memory

        cl_bool device_host_unified_memory = false;

        if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_HOST_UNIFIED_MEMORY, sizeof (device_host_unified_memory), &device_host_unified_memory, NULL) == -1)
        {
          device_skip (device_param, "clGetDeviceInfo() failed");

          continue;
        }

        device_param->device_host_unified_memory = (device_host_unified_memory == CL_TRUE) ? 1 : 0;

        // max_compute_units

        cl_uint device_processors = 0;

        if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_MAX_COMPUTE_UNITS, sizeof (device_processors), &device_processors, NULL) == -1)
        {
          device_skip (device_param, "clGetDeviceInfo() failed");

          continue;
        }

        device_param->device_processors = device_processors;

        // Intel iGPU need to be "corrected".
        // From clinfo:
        // Max compute units: 32
        // Preferred work group size multiple (device): 64
        // Preferred work group size multiple (kernel): 64
        // This is misleading.

        if ((device_param->opencl_device_type & CL_DEVICE_TYPE_GPU) && (device_param->device_host_unified_memory == 1) && (device_param->opencl_device_vendor_id == VENDOR_ID_INTEL_SDK))
        {
          device_param->device_processors = 1;
        }

        // We have 32 threads now
        //if ((device_param->device_processors == 1) && (device_param->device_host_unified_memory == 1))
        //{
          // APUs return some weird numbers. These values seem more appropriate (from rocminfo)
          //Compute Unit:            2
          //SIMDs per CU:            2
          //Wavefront Size:          32(0x20)
          //Max Waves Per CU:        32(0x20)

        //  device_param->device_processors = 2 * 32;
        //}

        #if defined (__APPLE__)
        if (device_param->opencl_device_type & CL_DEVICE_TYPE_GPU)
        {
          if (backend_ctx->metal_devices_cnt > 0 && backend_ctx->metal_devices_active > 0)
          {
            for (int metal_devices_idx = 0; metal_devices_idx < backend_ctx->metal_devices_cnt; metal_devices_idx++)
            {
              const int tmp_backend_devices_idx = backend_ctx->backend_device_from_metal[metal_devices_idx];

              hc_device_param_t *tmp_device_param = backend_ctx->devices_param + tmp_backend_devices_idx;

              if (strstr (device_param->device_name, tmp_device_param->device_name) || strstr (tmp_device_param->device_name, device_param->device_name))
              {
                // can't detect the actual value of device_processors on macOS Intel with Metal
                // set the value of Metal device_processor from OpenCL to solve the issue
                if (tmp_device_param->device_processors != device_param->device_processors)
                {
                  tmp_device_param->device_processors = device_param->device_processors;

                  break;
                }
              }
            }
          }
        }
        #endif // __APPLE__

        // device_global_mem

        cl_ulong device_global_mem = 0;

        if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_GLOBAL_MEM_SIZE, sizeof (device_global_mem), &device_global_mem, NULL) == -1)
        {
          device_skip (device_param, "clGetDeviceInfo() failed");

          continue;
        }

        device_param->device_global_mem = device_global_mem;

        device_param->device_available_mem = 0;

        // device_cache_size

        cl_ulong device_cache_size = 0;

        if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_GLOBAL_MEM_CACHE_SIZE, sizeof (device_cache_size), &device_cache_size, NULL) == -1) device_cache_size = 0;

        device_param->device_cache_size = (u64) device_cache_size;

        // device_maxmem_alloc

        cl_ulong device_maxmem_alloc = 0;

        if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_MAX_MEM_ALLOC_SIZE, sizeof (device_maxmem_alloc), &device_maxmem_alloc, NULL) == -1)
        {
          device_skip (device_param, "clGetDeviceInfo() failed");

          continue;
        }

        device_param->device_maxmem_alloc = device_maxmem_alloc;

        if (device_param->device_host_unified_memory == 1)
        {
          // so, we actually have only half the memory because we need the same buffers on host side

          device_param->device_maxmem_alloc /= 2;
        }

        // max_work_group_size

        size_t device_maxworkgroup_size = 0;

        if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_MAX_WORK_GROUP_SIZE, sizeof (device_maxworkgroup_size), &device_maxworkgroup_size, NULL) == -1)
        {
          device_skip (device_param, "clGetDeviceInfo() failed");

          continue;
        }

        // Most likely just 3 dimensions, but let's support more since the API permits that
        cl_uint max_dimensions = 0;

        if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_MAX_WORK_ITEM_DIMENSIONS, sizeof (max_dimensions), &max_dimensions, NULL) == -1)
        {
          device_skip (device_param, "clGetDeviceInfo() failed");

          continue;
        }

        if (max_dimensions > 16)
        {
          event_log_warning (hashcat_ctx, "* Device #%u: %u dimensions is a lot, cannot read work item dimensions.", device_param->device_id + 1, max_dimensions);
        }
        else
        {
          size_t work_item_sizes[16] = { 0 };

          if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_MAX_WORK_ITEM_SIZES, sizeof (work_item_sizes[0]) * max_dimensions, work_item_sizes, NULL) == -1)
          {
            device_skip (device_param, "clGetDeviceInfo() failed");

            continue;
          }

          // Those maximums are the same on most devices but not all, e.g. on Adreno GPUs it's 2048 total, but up to 1024x1024x64.
          // Clamp the max workgroup size to the 1st dimension max size so we don't exceed that limit.
          device_maxworkgroup_size = MIN (device_maxworkgroup_size, work_item_sizes[0]);
        }

        device_param->device_maxworkgroup_size = device_maxworkgroup_size;

        // max_clock_frequency

        cl_uint device_maxclock_frequency = 0;

        if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_MAX_CLOCK_FREQUENCY, sizeof (device_maxclock_frequency), &device_maxclock_frequency, NULL) == -1)
        {
          device_skip (device_param, "clGetDeviceInfo() failed");

          continue;
        }

        device_param->device_maxclock_frequency = device_maxclock_frequency;

        // device_endian_little

        cl_bool device_endian_little = CL_FALSE;

        if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_ENDIAN_LITTLE, sizeof (device_endian_little), &device_endian_little, NULL) == -1)
        {
          device_skip (device_param, "clGetDeviceInfo() failed");

          continue;
        }

        if (device_endian_little == CL_FALSE)
        {
          event_log_error (hashcat_ctx, "* Device #%u: This device is not little-endian.", device_id + 1);

          device_skip (device_param, "not little endian");
        }

        // device_available

        cl_bool device_available = CL_FALSE;

        if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_AVAILABLE, sizeof (device_available), &device_available, NULL) == -1)
        {
          device_skip (device_param, "clGetDeviceInfo() failed");

          continue;
        }

        if (device_available == CL_FALSE)
        {
          event_log_error (hashcat_ctx, "* Device #%u: This device is not available.", device_id + 1);

          device_skip (device_param, "the runtime reports it unavailable");
        }

        // device_compiler_available

        cl_bool device_compiler_available = CL_FALSE;

        if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_COMPILER_AVAILABLE, sizeof (device_compiler_available), &device_compiler_available, NULL) == -1)
        {
          device_skip (device_param, "clGetDeviceInfo() failed");

          continue;
        }

        if (device_compiler_available == CL_FALSE)
        {
          event_log_error (hashcat_ctx, "* Device #%u: No compiler is available for this device.", device_id + 1);

          device_skip (device_param, "no compiler for this device");
        }

        // device_execution_capabilities

        cl_device_exec_capabilities device_execution_capabilities;

        if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_EXECUTION_CAPABILITIES, sizeof (device_execution_capabilities), &device_execution_capabilities, NULL) == -1)
        {
          device_skip (device_param, "clGetDeviceInfo() failed");

          continue;
        }

        if ((device_execution_capabilities & CL_EXEC_KERNEL) == 0)
        {
          event_log_error (hashcat_ctx, "* Device #%u: This device does not support executing kernels.", device_id + 1);

          device_skip (device_param, "cannot execute kernels");
        }

        // device_extensions

        size_t device_extensions_size;

        if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_EXTENSIONS, 0, NULL, &device_extensions_size) == -1)
        {
          device_skip (device_param, "clGetDeviceInfo() failed");

          continue;
        }

        char *device_extensions = (char *) hcmalloc (device_extensions_size + 1);

        if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_EXTENSIONS, device_extensions_size, device_extensions, NULL) == -1)
        {
          device_skip (device_param, "clGetDeviceInfo() failed");

          hcfree (device_extensions);

          continue;
        }

        // cl_khr_global_int32_base_atomics and cl_khr_byte_addressable_store used to be tested here.
        // Both became core in OpenCL 1.1 and the floor above is 1.2, so no device that reaches this
        // point can be missing either one. The tests were substring matches as well, so a device
        // naming any extension ending in base_atomics satisfied the first of them.

        // The sysfs hwmon backends find a device by its PCI address, and cl_khr_pci_bus_info is the
        // portable way to ask for one. Mesa's rusticl is the runtime that needs this: it exposes AMD
        // GPUs but answers none of the AMD or Intel specific queries below, so without this the
        // address stays at 0000:00:00.0 and every temperature, fan and clock read fails.

        // cl_amd_device_attribute_query carries CL_DEVICE_GLOBAL_FREE_MEMORY_AMD, the one OpenCL
        // query that reports free device memory. Recorded here because device_extensions is local.

        device_param->has_amd_device_attribute_query = (strstr (device_extensions, "cl_amd_device_attribute_query") != NULL);

        if (strstr (device_extensions, "cl_khr_pci_bus_info") != NULL)
        {
          // ext_OpenCL.h includes CL/cl.h and not CL/cl_ext.h, so the extension is spelled out here
          // the same way the Intel one is further down. Both use token 0x410F: the Khronos extension
          // was standardised from Intel's and kept its value.

          #define CL_DEVICE_PCI_BUS_INFO_KHR 0x410F

          typedef struct _cl_device_pci_bus_info_khr {
              cl_uint pci_domain;
              cl_uint pci_bus;
              cl_uint pci_device;
              cl_uint pci_function;
          } cl_device_pci_bus_info_khr;

          cl_device_pci_bus_info_khr pci_info;

          if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_PCI_BUS_INFO_KHR, sizeof (pci_info), &pci_info, NULL) == 0)
          {
            device_param->pcie_domain   = (u8) pci_info.pci_domain;
            device_param->pcie_bus      = (u8) pci_info.pci_bus;
            device_param->pcie_device   = (u8) pci_info.pci_device;
            device_param->pcie_function = (u8) pci_info.pci_function;
          }
        }

        hcfree (device_extensions);

        // device_preferred_wgs_multiple

        // There is no global query for this attribute on OpenCL that is not linked to a specific kernel, so we set it to a fixed value
        // and later in the code we add vendor specific extensions to query it

        if (device_param->opencl_device_type & CL_DEVICE_TYPE_GPU)
        {
          device_param->device_preferred_wgs_multiple = 32;
        }
        else if (device_param->opencl_device_type & CL_DEVICE_TYPE_CPU)
        {
          device_param->device_preferred_wgs_multiple = 1;
        }
        else
        {
          // redundant for readability

          device_param->device_preferred_wgs_multiple = 1;
        }

        // device_local_mem_type

        cl_device_local_mem_type device_local_mem_type;

        if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_LOCAL_MEM_TYPE, sizeof (device_local_mem_type), &device_local_mem_type, NULL) == -1)
        {
          device_skip (device_param, "clGetDeviceInfo() failed");

          continue;
        }

        device_param->device_local_mem_type = device_local_mem_type;

        // device_max_constant_buffer_size

        cl_ulong device_max_constant_buffer_size;

        if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_MAX_CONSTANT_BUFFER_SIZE, sizeof (device_max_constant_buffer_size), &device_max_constant_buffer_size, NULL) == -1)
        {
          device_skip (device_param, "clGetDeviceInfo() failed");

          continue;
        }

        if (device_local_mem_type == CL_LOCAL)
        {
          if (device_max_constant_buffer_size < 65536)
          {
            event_log_error (hashcat_ctx, "* Device #%u: This device's constant buffer size is too small.", device_id + 1);

            device_skip (device_param, "constant memory below 65536 bytes");
          }
        }

        // device_local_mem_size

        cl_ulong device_local_mem_size = 0;

        if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_LOCAL_MEM_SIZE, sizeof (device_local_mem_size), &device_local_mem_size, NULL) == -1)
        {
          device_skip (device_param, "clGetDeviceInfo() failed");

          continue;
        }

        if (device_local_mem_type == CL_LOCAL)
        {
          if (device_local_mem_size < 32768)
          {
            event_log_error (hashcat_ctx, "* Device #%u: This device's local mem size is too small.", device_id + 1);

            device_skip (device_param, "local memory below 32768 bytes");
          }
        }

        // workaround inc!
        // allocating all reported local memory causes jit to fail with: SC failed. No reason given.
        // if we limit ourself to 32k it seems to work

        if (device_param->opencl_device_type & CL_DEVICE_TYPE_GPU)
        {
          if (device_param->opencl_platform_vendor_id == VENDOR_ID_APPLE)
          {
            if (device_param->opencl_device_vendor_id == VENDOR_ID_AMD)
            {
              device_local_mem_size = MIN (device_local_mem_size, 32768);
            }
          }
        }

        device_param->device_local_mem_size = device_local_mem_size;

        // handling known bugs on POCL

        // POCL < 1.9 doesn't like quotes in the include path, see:
        // https://github.com/hashcat/hashcat/issues/2950
        // https://github.com/pocl/pocl/issues/962

        // POCL < 1.5 and older LLVM versions are known to fail compiling kernels
        // https://github.com/hashcat/hashcat/issues/2344

        // we need to inform the user to update

        if (opencl_platform_vendor_id == VENDOR_ID_POCL)
        {
          bool pocl_skip = false;

          char *pocl_version_ptr = strstr (opencl_platform_version, "PoCL ");
          char *llvm_version_ptr = strstr (opencl_platform_version, "LLVM ");

          if (pocl_version_ptr != NULL)
          {
            int pocl_maj = 0;
            int pocl_min = 0;

            const int res1 = sscanf (pocl_version_ptr, "PoCL %d.%d", &pocl_maj, &pocl_min);

            if (res1 == 2)
            {
              const int pocl_version = (pocl_maj * 100) + pocl_min;

              if (pocl_version < HC_MIN_POCL_VERSION)
              {
                pocl_skip = true;
              }
            }
          }
          else
          {
            pocl_skip = true;
          }

          // A PoCL built without LLVM only forwards to a remote or proxied device, whose own driver
          // compiles the kernels, so there is no LLVM version to report and none that can be too
          // old.

          if (llvm_version_ptr != NULL)
          {
            int llvm_maj = 0;
            int llvm_min = 0;

            const int res2 = sscanf (llvm_version_ptr, "LLVM %d.%d", &llvm_maj, &llvm_min);

            if (res2 == 2)
            {
              const int llvm_version = (llvm_maj * 100) + llvm_min;

              if (llvm_version < HC_MIN_POCL_LLVM_VERSION)
              {
                pocl_skip = true;
              }
            }
          }

          if (pocl_skip == true)
          {
            if (user_options->force == false)
            {
              event_log_error (hashcat_ctx, "* Device #%u: Outdated PoCL OpenCL runtime detected!", device_id + 1);

              if (user_options->quiet == false)
              {
                event_log_warning (hashcat_ctx, "You can use --force to override, but do not report related errors.");
                event_log_warning (hashcat_ctx, NULL);
              }

              device_skip (device_param, "unsupported driver, --force overrides");
            }
          }
        }

        #if defined (__linux__)
        if (opencl_platform_vendor_id == VENDOR_ID_AMD)
        {
          if (strchr (folder_config->cpath_real, ' ') != NULL)
          {
            if (user_options->force == false)
            {
              event_log_error (hashcat_ctx, "* Device #%u: Unusable OpenCL include-path! (spaces detected)", device_id + 1);

              if (user_options->quiet == false)
              {
                event_log_warning (hashcat_ctx, "Consider moving hashcat to a path with no spaces.");
                event_log_warning (hashcat_ctx, "You can use --force to override, but do not report related errors.");
                event_log_warning (hashcat_ctx, NULL);
              }

              device_skip (device_param, "unsupported driver, --force overrides");
            }
          }
        }
        #endif

        // A device whose version string named Beignet or Mesa used to be skipped here, from issues
        // 2243 and 2269. Both runtimes are gone: Beignet was last released in 2018, and Mesa has
        // removed Clover, which is what issue 2269 was about. Mesa's OpenCL is rusticl now, and the
        // test never reached it anyway, because rusticl answers CL_DEVICE_VERSION as plain
        // "OpenCL 3.0" with no vendor name in it. What the test could still do is skip some unrelated
        // runtime whose version string happens to carry one of those two words.

        // Since some times we get reports from users about not working hashcat, dropping error messages like:
        // CL_INVALID_COMMAND_QUEUE and CL_OUT_OF_RESOURCES
        // Turns out that this is caused by Intel OpenCL runtime handling their GPU devices
        // Disable such devices unless the user forces to use it
        // This is successfully workaround with new threading model and new memory management
        // Tested on Windows 10
        // OpenCL.Version.: OpenCL C 2.1
        // Driver.Version.: 23.20.16.4973

        /*
        #if !defined (__APPLE__)
        if (opencl_device_type & CL_DEVICE_TYPE_GPU)
        {
          if ((device_param->opencl_device_vendor_id == VENDOR_ID_INTEL_SDK) || (device_param->opencl_device_vendor_id == VENDOR_ID_INTEL_BEIGNET))
          {
            if (user_options->force == false)
            {
              if (user_options->quiet == false) event_log_warning (hashcat_ctx, "* Device #%u: Intel's OpenCL runtime (GPU only) is currently broken.", device_id + 1);
              if (user_options->quiet == false) event_log_warning (hashcat_ctx, "             We are waiting for updated OpenCL drivers from Intel.");
              if (user_options->quiet == false) event_log_warning (hashcat_ctx, "             You can use --force to override, but do not report related errors.");
              if (user_options->quiet == false) event_log_warning (hashcat_ctx, NULL);

              device_param->skipped = true;
            }
          }
        }
        #endif // __APPLE__
        */

        // skipped

        if (backend_ctx->backend_devices_filter[device_id] == 1)
        {
          device_skip (device_param, NULL);
        }

        if ((backend_ctx->opencl_device_types_filter & (opencl_device_type)) == 0)
        {
          device_skip (device_param, NULL);
        }

        /* no longer valid after macOS 13.0
        #if defined (__APPLE__)
        if (opencl_device_type & CL_DEVICE_TYPE_GPU)
        {
          //if (user_options->force == false)
          if (device_param->skipped == false)
          {
            if (user_options->quiet == false)
            {
              event_log_warning (hashcat_ctx, "* Device #%u: Apple's OpenCL drivers (GPU) are known to be unreliable.", device_id + 1);
              event_log_warning (hashcat_ctx, "             You have been warned.");
              //event_log_warning (hashcat_ctx, "  There are many reports of false negatives and other issues.");
              //event_log_warning (hashcat_ctx, "  This is not a hashcat issue. Other projects report issues with these drivers.");
              //event_log_warning (hashcat_ctx, "  You can use --force to override, but do not report related errors. You have been warned.");
              event_log_warning (hashcat_ctx, NULL);
            }

            //device_param->skipped = true;
          }
        }
        #endif // __APPLE__
        */

        // driver_version

        if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DRIVER_VERSION, 0, NULL, &param_value_size) == -1)
        {
          device_skip (device_param, "clGetDeviceInfo() failed");

          continue;
        }

        char *opencl_driver_version = (char *) hcmalloc (param_value_size);

        if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DRIVER_VERSION, param_value_size, opencl_driver_version, NULL) == -1)
        {
          device_skip (device_param, "clGetDeviceInfo() failed");

          hcfree (opencl_driver_version);

          continue;
        }

        device_param->opencl_driver_version = opencl_driver_version;

        // vendor specific

        if (device_param->opencl_device_type & CL_DEVICE_TYPE_CPU)
        {
          #if defined (__APPLE__)
          if (device_param->opencl_platform_vendor_id == VENDOR_ID_APPLE)
          {
            backend_ctx->need_iokit = true;
          }
          #endif

          #if defined (__linux__)
          backend_ctx->need_sysfs_cpu = true;
          #endif
        }

        if (device_param->opencl_device_type & CL_DEVICE_TYPE_GPU)
        {
          if ((device_param->opencl_platform_vendor_id == VENDOR_ID_AMD) && (device_param->opencl_device_vendor_id == VENDOR_ID_AMD))
          {
            backend_ctx->need_adl = true;
          }

          // sysfs reaches the card through its PCI address, so it works for an AMD GPU whichever
          // OpenCL platform exposes it. Testing the platform as well would leave out Mesa's rusticl,
          // which reports its own name there.

          if (device_param->opencl_device_vendor_id == VENDOR_ID_AMD)
          {
            #if defined (__linux__)
            backend_ctx->need_sysfs_amdgpu = true;
            #endif
          }

          if ((device_param->opencl_platform_vendor_id == VENDOR_ID_NV) && (device_param->opencl_device_vendor_id == VENDOR_ID_NV))
          {
            backend_ctx->need_nvml = true;
          }

          if (device_param->opencl_device_vendor_id == VENDOR_ID_INTEL_SDK)
          {
            #if defined (__linux__)
            backend_ctx->need_sysfs_intelgpu = true;
            #endif
          }

          #if defined (__APPLE__)
          if (strncmp (device_param->device_name, "Apple M", 7) == 0)
          {
            if (device_param->opencl_platform_vendor_id == VENDOR_ID_APPLE)
            {
              backend_ctx->need_iokit = true;
            }
          }
          #endif
        }

        if (device_param->opencl_device_type & CL_DEVICE_TYPE_GPU)
        {
          if (device_param->opencl_platform_vendor_id == VENDOR_ID_INTEL_SDK)
          {
            #define CL_DEVICE_NUM_SLICES_INTEL                 0x4252
            #define CL_DEVICE_NUM_SUB_SLICES_PER_SLICE_INTEL   0x4253
            #define CL_DEVICE_NUM_EUS_PER_SUB_SLICE_INTEL      0x4254
            #define CL_DEVICE_NUM_THREADS_PER_EU_INTEL         0x4255

            //cl_uint num_slices;
            //cl_uint num_subslices_per_slice;
            cl_uint num_eus_per_subslice;
            cl_uint num_threads_per_eu;

            if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_NUM_EUS_PER_SUB_SLICE_INTEL, sizeof (num_eus_per_subslice), &num_eus_per_subslice, NULL) == -1)
            {
              device_skip (device_param, "clGetDeviceInfo() failed");

              continue;
            }

            if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_NUM_THREADS_PER_EU_INTEL, sizeof (num_threads_per_eu), &num_threads_per_eu, NULL) == -1)
            {
              device_skip (device_param, "clGetDeviceInfo() failed");

              continue;
            }

            device_param->device_processors = num_eus_per_subslice;

            device_param->device_preferred_wgs_multiple = num_threads_per_eu;

            #define CL_DEVICE_PCI_BUS_INFO_INTEL 0x410F

            typedef struct _cl_device_pci_bus_info_intel {
                cl_uint pci_domain;
                cl_uint pci_bus;
                cl_uint pci_device;
                cl_uint pci_function;
            } cl_device_pci_bus_info_intel;

            cl_device_pci_bus_info_intel pci_info;

            if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_PCI_BUS_INFO_INTEL, sizeof (pci_info), &pci_info, NULL) == 0)
            {
              // If this is not supported we will silently ignore. Most of the Intel GPU's do not support this

              device_param->pcie_domain   = pci_info.pci_domain;
              device_param->pcie_bus      = pci_info.pci_bus;
              device_param->pcie_device   = pci_info.pci_device;
              device_param->pcie_function = pci_info.pci_function;
            }
          }

          if ((device_param->opencl_platform_vendor_id == VENDOR_ID_APPLE) && (device_param->opencl_device_vendor_id == VENDOR_ID_AMD))
          {
            // from https://www.khronos.org/registry/OpenCL/extensions/amd/cl_amd_device_attribute_query.txt
            #define CL_DEVICE_WAVEFRONT_WIDTH_AMD                   0x4043

            // crazy, but apple does not support this query!
            // the best alternative is "Preferred work group size multiple (kernel)", but requires to specify a kernel.
            // so we will set device_preferred_wgs_multiple intentionally to 0 because otherwise it it set to 8 by default.
            // we then assign the value device_preferred_wgs_multiple a small kernel like bzero after test if this was set to 0.

            // Update macOS 13.x: this strategy doesn't work for algorithms that require high memory like scrypt.
            // Let's use a fixed thread count instead
            //device_param->device_preferred_wgs_multiple = 0;

            device_param->device_preferred_wgs_multiple = 32;
          }

          if ((device_param->opencl_platform_vendor_id == VENDOR_ID_AMD) && (device_param->opencl_device_vendor_id == VENDOR_ID_AMD))
          {
            cl_uint device_wavefront_width_amd;

            // from https://www.khronos.org/registry/OpenCL/extensions/amd/cl_amd_device_attribute_query.txt
            #define CL_DEVICE_WAVEFRONT_WIDTH_AMD                   0x4043

            if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_WAVEFRONT_WIDTH_AMD, sizeof (device_wavefront_width_amd), &device_wavefront_width_amd, NULL) == -1)
            {
              device_skip (device_param, "clGetDeviceInfo() failed");

              continue;
            }

            device_param->device_preferred_wgs_multiple = device_wavefront_width_amd;

            cl_device_topology_amd amdtopo;

            if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_TOPOLOGY_AMD, sizeof (amdtopo), &amdtopo, NULL) == -1)
            {
              device_skip (device_param, "clGetDeviceInfo() failed");

              continue;
            }

            device_param->pcie_domain   = 0; // no attribute to query
            device_param->pcie_bus      = amdtopo.pcie.bus;
            device_param->pcie_device   = amdtopo.pcie.device;
            device_param->pcie_function = amdtopo.pcie.function;

            if (user_options->stdout_flag == false)
            {
              // recommend HIP

              if ((backend_ctx->hip == NULL) || (backend_ctx->hiprtc == NULL))
              {
                if (user_options->backend_ignore_hip == false)
                {
                  if (backend_ctx->rc_hip_init == -1)
                  {
                    event_log_warning (hashcat_ctx, "Failed to initialize the AMD main driver HIP runtime library.");
                    event_log_warning (hashcat_ctx, "Could not open libamdhip64.so, nor any libamdhip64.so.N beside it, nor Hygon DTK's libgalaxyhip.so. Install the AMD HIP SDK or Hygon DTK, or on a distribution that splits its packages, the runtime package providing the soname.");
                    event_log_warning (hashcat_ctx, NULL);
                  }
                  else
                  {
                    event_log_warning (hashcat_ctx, "Successfully initialized the AMD main driver HIP runtime library.");
                    event_log_warning (hashcat_ctx, NULL);
                  }

                  if (backend_ctx->rc_hiprtc_init == -1)
                  {
                    event_log_warning (hashcat_ctx, "Failed to initialize AMD HIP RTC library.");
                    event_log_warning (hashcat_ctx, "Could not open libhiprtc.so, nor any libhiprtc.so.N beside it. Install the AMD HIP SDK, or on a distribution that splits its packages, the runtime package providing the soname.");
                    event_log_warning (hashcat_ctx, NULL);
                  }
                  else
                  {
                    event_log_warning (hashcat_ctx, "Successfully initialized AMD HIP RTC library.");
                    event_log_warning (hashcat_ctx, NULL);
                  }
                }
              }
            }
          }

          if ((device_param->opencl_platform_vendor_id == VENDOR_ID_NV) && (device_param->opencl_device_vendor_id == VENDOR_ID_NV))
          {
            cl_uint device_warp_size_nv;

            // from deps/OpenCL-Headers/CL/cl_ext.h
            #define CL_DEVICE_WARP_SIZE_NV                      0x4003

            if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_WARP_SIZE_NV, sizeof (device_warp_size_nv), &device_warp_size_nv, NULL) == -1)
            {
              device_skip (device_param, "clGetDeviceInfo() failed");

              continue;
            }

            device_param->device_preferred_wgs_multiple = device_warp_size_nv;

            cl_uint pci_bus_id_nv;  // is cl_uint the right type for them??
            cl_uint pci_slot_id_nv;

            if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_PCI_BUS_ID_NV, sizeof (pci_bus_id_nv), &pci_bus_id_nv, NULL) == -1)
            {
              device_skip (device_param, "clGetDeviceInfo() failed");

              continue;
            }

            if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_PCI_SLOT_ID_NV, sizeof (pci_slot_id_nv), &pci_slot_id_nv, NULL) == -1)
            {
              device_skip (device_param, "clGetDeviceInfo() failed");

              continue;
            }

            device_param->pcie_domain   = 0; // no attribute to query
            device_param->pcie_bus      = (u8) (pci_bus_id_nv);
            device_param->pcie_device   = (u8) (pci_slot_id_nv >> 3);
            device_param->pcie_function = (u8) (pci_slot_id_nv & 7);

            int sm_minor = 0;
            int sm_major = 0;

            if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_COMPUTE_CAPABILITY_MINOR_NV, sizeof (sm_minor), &sm_minor, NULL) == -1)
            {
              device_skip (device_param, "clGetDeviceInfo() failed");

              continue;
            }

            if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_COMPUTE_CAPABILITY_MAJOR_NV, sizeof (sm_major), &sm_major, NULL) == -1)
            {
              device_skip (device_param, "clGetDeviceInfo() failed");

              continue;
            }

            device_param->sm_minor = sm_minor;
            device_param->sm_major = sm_major;

            cl_uint kernel_exec_timeout = 0;

            if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_KERNEL_EXEC_TIMEOUT_NV, sizeof (kernel_exec_timeout), &kernel_exec_timeout, NULL) == -1)
            {
              device_skip (device_param, "clGetDeviceInfo() failed");

              continue;
            }

            device_param->kernel_exec_timeout = kernel_exec_timeout;

            if (user_options->stdout_flag == false)
            {
              // recommend CUDA

              if ((backend_ctx->cuda == NULL) || (backend_ctx->nvrtc == NULL))
              {
                if (user_options->backend_ignore_cuda == false)
                {
                  if (backend_ctx->rc_cuda_init == -1)
                  {
                    event_log_warning (hashcat_ctx, "Failed to initialize the NVIDIA main driver CUDA runtime library.");
                    event_log_warning (hashcat_ctx, NULL);
                  }
                  else
                  {
                    event_log_warning (hashcat_ctx, "Successfully initialized the NVIDIA main driver CUDA runtime library.");
                    event_log_warning (hashcat_ctx, NULL);
                  }

                  if (backend_ctx->rc_nvrtc_init == -1)
                  {
                    event_log_warning (hashcat_ctx, "Failed to initialize NVIDIA RTC library.");
                    event_log_warning (hashcat_ctx, NULL);
                  }
                  else
                  {
                    event_log_warning (hashcat_ctx, "Successfully initialized NVIDIA RTC library.");
                    event_log_warning (hashcat_ctx, NULL);
                  }

                  event_log_warning (hashcat_ctx, "* Device #%u: CUDA SDK Toolkit not installed or incorrectly installed.", device_id + 1);
                  event_log_warning (hashcat_ctx, "             CUDA SDK Toolkit required for proper device support and utilization.");
                  event_log_warning (hashcat_ctx, "             For more information, see: https://hashcat.net/faq/wrongdriver");
                  event_log_warning (hashcat_ctx, "             Falling back to OpenCL runtime.");

                  event_log_warning (hashcat_ctx, NULL);

                  if ((backend_ctx->rc_cuda_init == 0) && (backend_ctx->rc_nvrtc_init == -1))
                  {
                    // This build is a Windows binary, so the machine reading this is running Windows
                    // rather than WSL2, where a Linux build would be running instead. The Windows
                    // toolkit is therefore the answer, and WSL2 is a second route rather than the
                    // first one to name.

                    #if defined (_WIN)
                    event_log_warning (hashcat_ctx, "The NVIDIA RTC library that hashcat compiles its kernels with comes with the CUDA Toolkit.");
                    event_log_warning (hashcat_ctx, "Install the Windows build of it from https://developer.nvidia.com/cuda-downloads, choosing");
                    event_log_warning (hashcat_ctx, "Windows and the version of it you are on. The GPU driver on its own does not carry it.");
                    event_log_warning (hashcat_ctx, NULL);

                    event_log_warning (hashcat_ctx, "Running hashcat inside WSL2 reaches CUDA as well, using the Linux build of hashcat and the");
                    event_log_warning (hashcat_ctx, "Linux CUDA Toolkit installed inside it. No NVIDIA GPU driver is installed inside WSL2 itself.");
                    event_log_warning (hashcat_ctx, "For all details: https://docs.nvidia.com/cuda/wsl-user-guide/index.html");
                    event_log_warning (hashcat_ctx, NULL);

                    #endif
                  }
                }
              }
            }
          }
        }

        // instruction set

        // fixed values works only for nvidia devices
        // dynamical values for amd see time intensive section below

        if ((device_param->opencl_device_type & CL_DEVICE_TYPE_GPU) && (device_param->opencl_platform_vendor_id == VENDOR_ID_NV))
        {
          const int sm = (device_param->sm_major * 10) + device_param->sm_minor;

          device_param->has_add   = (sm >= 12) ? true : false;
          device_param->has_addc  = (sm >= 12) ? true : false;
          device_param->has_sub   = (sm >= 12) ? true : false;
          device_param->has_subc  = (sm >= 12) ? true : false;
          device_param->has_bfe   = (sm >= 20) ? true : false;
          device_param->has_lop3  = (sm >= 50) ? true : false;
          device_param->has_shfw  = (sm >= 32) ? true : false;
        }

        // common driver check

        if (device_param->skipped == false)
        {
          if ((user_options->force == false) && (user_options->backend_info == 0))
          {
            // A version below the floor and a version that could not be read at all are different
            // answers and used to produce the same one. None of these strings has a format the
            // vendor specifies, so the day one of them changes shape, every user of that runtime is
            // told their driver is outdated and every one of their devices is skipped. That is a
            // worse failure than the one this guards against, and it arrives without anybody having
            // changed anything. An unreadable version now warns once and the device runs.

            bool warn_and_skip    = false;
            bool version_unknown  = false;

            if (opencl_device_type & CL_DEVICE_TYPE_CPU)
            {
              if (device_param->opencl_platform_vendor_id == VENDOR_ID_INTEL_SDK)
              {
                int opencl_driver1 = 0;
                int opencl_driver2 = 0;
                int opencl_driver3 = 0;
                int opencl_driver4 = 0;

                const int res18 = sscanf (device_param->opencl_driver_version, "%d.%d.%d.%d", &opencl_driver1, &opencl_driver2, &opencl_driver3, &opencl_driver4);

                if (res18 == 4)
                {
                  if (opencl_driver1 < HC_MIN_INTEL_CPU_DRIVER) warn_and_skip = true;
                }
                else
                {
                  version_unknown = true;
                }
              }
            }
            else if (opencl_device_type & CL_DEVICE_TYPE_GPU)
            {
              if (device_param->opencl_platform_vendor_id == VENDOR_ID_AMD)
              {
                int opencl_driver1 = 0;
                int opencl_driver2 = 0;

                const int res18 = sscanf (device_param->opencl_driver_version, "%d.%d", &opencl_driver1, &opencl_driver2);

                if (res18 == 2)
                {
                  if (opencl_driver1 < HC_MIN_AMD_OCL_DRIVER) warn_and_skip = true;
                }
                else
                {
                  version_unknown = true;
                }
              }

              if (device_param->opencl_platform_vendor_id == VENDOR_ID_NV)
              {
                int version_maj = 0;
                int version_min = 0;

                const int r = sscanf (device_param->opencl_driver_version, "%d.%d", &version_maj, &version_min);

                if (r == 2)
                {
                  if (version_maj < HC_MIN_NV_OCL_DRIVER) warn_and_skip = true;
                }
                else
                {
                  version_unknown = true;
                }

                if (device_param->sm_major < 5)
                {
                  if (user_options->quiet == false)
                  {
                    event_log_warning (hashcat_ctx, "* Device #%u: This hardware has outdated CUDA compute capability (%u.%u).", device_id + 1, device_param->sm_major, device_param->sm_minor);
                    event_log_warning (hashcat_ctx, "             For modern OpenCL performance, upgrade to hardware that supports");
                    event_log_warning (hashcat_ctx, "             CUDA compute capability version 5.0 (Maxwell) or higher.");
                  }
                }

                // if (device_param->kernel_exec_timeout != 0)
                // {
                //   if ((user_options->quiet == false) && (is_virtualized == false))
                //   {
                //     event_log_warning (hashcat_ctx, "* Device #%u: WARNING! Kernel exec timeout is not disabled.", device_id + 1);
                //     event_log_warning (hashcat_ctx, "             This may cause \"CL_OUT_OF_RESOURCES\" or related errors.");
                //     event_log_warning (hashcat_ctx, "             To disable the timeout, see: https://hashcat.net/q/timeoutpatch");
                //   }
                // }
              }

              #if defined (__APPLE__)

              // Apple's OpenCL has no version to read, so this used to pull a build date out of the
              // driver version string with strptime and compare it against 1662940800, which is
              // Xcode 14's release date as a time_t. Any string that did not parse was treated as a
              // driver too old, which made the check as much a test of the string's shape as of the
              // driver.
              //
              // The requirement being expressed is a macOS version, and docs/changes.txt has said
              // macOS 13.0 since that release, so ask macOS instead.

              if (__builtin_available (HC_MIN_MACOS, *))
              {
                // supported
              }
              else
              {
                warn_and_skip = true;
              }

              #endif // __APPLE__
            }

            if (warn_and_skip == true)
            {
              // The block above covers Intel on the CPU and AMD, NVIDIA and Apple on the GPU, so the
              // vendor has to come from the device rather than be named in the text.

              event_log_error (hashcat_ctx, "* Device #%u: Outdated or broken %s OpenCL runtime '%s' detected!", device_id + 1, device_param->opencl_device_vendor, device_param->opencl_driver_version);

              event_log_warning (hashcat_ctx, "You are STRONGLY encouraged to use the officially supported runtime.");
              event_log_warning (hashcat_ctx, "See hashcat.net for the officially supported OpenCL runtimes.");
              event_log_warning (hashcat_ctx, "See also: https://hashcat.net/faq/wrongdriver");
              event_log_warning (hashcat_ctx, "You can use --force to override this, but do not report related errors.");
              event_log_warning (hashcat_ctx, NULL);

              device_skip (device_param, "unsupported driver, --force overrides");

              continue;
            }

            if (version_unknown == true)
            {
              if (user_options->quiet == false)
              {
                event_log_warning (hashcat_ctx, "* Device #%u: Could not read a version out of the %s OpenCL driver string '%s'.", device_id + 1, device_param->opencl_device_vendor, device_param->opencl_driver_version);
                event_log_warning (hashcat_ctx, "             The device is used anyway. If it misbehaves, check the runtime version by hand.");
                event_log_warning (hashcat_ctx, NULL);
              }
            }
          }

          /**
           * activate device
           */

          if (is_virtualized == false) device_param->bridge_link_device = (*bridge_link_device)++;

          opencl_devices_active++;
        }
      }
    }
  }

  backend_ctx->opencl_devices_cnt     = opencl_devices_cnt;
  backend_ctx->opencl_devices_active  = opencl_devices_active;
}

static const char *backend_ctx_device_type_name (const cl_device_type opencl_device_type)
{
  if (opencl_device_type & CL_DEVICE_TYPE_CPU) return "CPU";
  if (opencl_device_type & CL_DEVICE_TYPE_GPU) return "GPU";

  return "device";
}

// The device the user should point --backend-devices-virthost at when the current one was rejected by
// the device type filter: the lowest numbered physical device that the filter does accept. 0 when the
// machine has none, and then there is nothing to suggest.

static int backend_ctx_virthost_suggestion (const backend_ctx_t *backend_ctx)
{
  for (int physical_devices_idx = 0; physical_devices_idx < backend_ctx->physical_devices_cnt; physical_devices_idx++)
  {
    const cl_device_type opencl_device_type = backend_ctx->physical_devices_type[physical_devices_idx];

    if ((backend_ctx->opencl_device_types_filter & opencl_device_type) == 0) continue;

    const int suggestion = physical_devices_idx + 1;

    return suggestion;
  }

  return 0;
}

// Virtualization runs every backend device on a single physical device, so that one device is the
// entire selection and the rest of the machine was never a candidate. Listing the inventory without
// saying so reads as hardware that hashcat cannot see, and the option that decides which device it is
// has to be named or there is no way to act on the message.

// Devices that were asked for and did not come up.
//
// A rig that starts with eleven of its twelve cards still runs, and the only sign of it is a line of
// runtime error somewhere above that does not say which device it belonged to and has scrolled past by
// the time the attack starts. So every loss is collected here and named once, after enumeration has
// printed everything else it is going to print.
//
// A device the user excluded carries no reason and is not a loss. Neither is one hashcat set aside on
// purpose, an integrated GPU beside a discrete one or a Metal device that is already present through
// OpenCL, because both of those say so themselves at the time.

static int backend_ctx_devices_lost (hashcat_ctx_t *hashcat_ctx)
{
  const backend_ctx_t  *backend_ctx  = hashcat_ctx->backend_ctx;
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (user_options->backend_info > 0) return 0;

  int lost_cnt = 0;

  for (int backend_devices_idx = 0; backend_devices_idx < backend_ctx->backend_devices_cnt; backend_devices_idx++)
  {
    const hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

    if (device_param->skipped == false) continue;
    if (device_param->skipped_reason[0] == 0) continue;

    // a device the user did not ask for is not missing from this run

    if (backend_ctx->backend_devices_filter[device_param->device_id] == 1) continue;

    lost_cnt++;
  }

  if (lost_cnt == 0) return 0;

  event_log_warning (hashcat_ctx, NULL);
  event_log_warning (hashcat_ctx, "%d device(s) were requested and did not come up:", lost_cnt);

  for (int backend_devices_idx = 0; backend_devices_idx < backend_ctx->backend_devices_cnt; backend_devices_idx++)
  {
    const hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

    if (device_param->skipped == false) continue;
    if (device_param->skipped_reason[0] == 0) continue;

    if (backend_ctx->backend_devices_filter[device_param->device_id] == 1) continue;

    event_log_warning (hashcat_ctx, "* Device #%u: %s, %s", device_param->device_id + 1, device_param->device_name, device_param->skipped_reason);
  }

  // Naming devices by hand is a statement about which hardware this run is for, so losing one of those
  // is an error rather than a note. Without -d the run was for whatever the machine has, and it carries
  // on with what came up.

  if (user_options->backend_devices == NULL)
  {
    event_log_warning (hashcat_ctx, NULL);

    return 0;
  }

  if (user_options->force == true)
  {
    event_log_warning (hashcat_ctx, "Continuing anyway because --force was given.");
    event_log_warning (hashcat_ctx, NULL);

    return 0;
  }

  event_log_warning (hashcat_ctx, NULL);

  event_log_error (hashcat_ctx, "Not every device named by -d %s came up, so this run would not be the one that was asked for.", user_options->backend_devices);
  event_log_error (hashcat_ctx, "Use --force to run on the devices that did.");

  return -1;
}

static void backend_ctx_devices_none_reason_virthost (hashcat_ctx_t *hashcat_ctx)
{
  const backend_ctx_t  *backend_ctx  = hashcat_ctx->backend_ctx;
  const user_options_t *user_options = hashcat_ctx->user_options;

  event_log_warning (hashcat_ctx, NULL);

  // The host device number is past the end of the physical device list. Every backend then counts
  // itself out and no device is created at all, which is not the machine having no device.

  if (backend_ctx->backend_devices_virthost == 0)
  {
    event_log_warning (hashcat_ctx, "--backend-devices-virthost=%u asks for device #%u, and this machine has %d.", user_options->backend_devices_virthost, user_options->backend_devices_virthost, backend_ctx->physical_devices_cnt);
    event_log_warning (hashcat_ctx, "That option picks the one physical device every virtual device runs on, so none were created.");
    event_log_warning (hashcat_ctx, "Run hashcat -I to see the device numbering.");

    return;
  }

  const int virthost = backend_ctx->backend_devices_virthost;

  const cl_device_type virthost_type = backend_ctx->physical_devices_type[virthost - 1];

  event_log_warning (hashcat_ctx, "Every virtual device is a copy of one physical device, and --backend-devices-virthost picks it.");
  event_log_warning (hashcat_ctx, "Here that is device #%d, a %s, so it is the only device this run could have used.", virthost, backend_ctx_device_type_name (virthost_type));

  if ((backend_ctx->opencl_device_types_filter & virthost_type) == 0)
  {
    if (user_options->opencl_device_types == NULL)
    {
      event_log_warning (hashcat_ctx, "The default device type selection excluded it.");
    }
    else
    {
      event_log_warning (hashcat_ctx, "-D %s excluded it. -D 1 is CPU and -D 2 is GPU.", user_options->opencl_device_types);
    }

    const int suggestion = backend_ctx_virthost_suggestion (backend_ctx);

    if (suggestion > 0)
    {
      event_log_warning (hashcat_ctx, "Device #%d is a %s. Add --backend-devices-virthost=%d to run on that one instead.", suggestion, backend_ctx_device_type_name (backend_ctx->physical_devices_type[suggestion - 1]), suggestion);
    }
  }
  else if (user_options->backend_devices != NULL)
  {
    event_log_warning (hashcat_ctx, "Check -d %s, which selects among the %d virtual device(s) and not among the physical ones.", user_options->backend_devices, backend_ctx->backend_devices_cnt);
  }

  event_log_warning (hashcat_ctx, "Run hashcat -I to see the device numbering.");
}

// Why nothing is left, printed under "No devices found/left."
//
// That sentence on its own describes the outcome and none of the cause, and everything needed to name
// the cause is in hand at this point: the filter this run used, what the machine actually reported, and
// whether a bridge is waiting for a device that will never arrive. A user whose 33 bridge units were all
// ready spent a day looking at hardware because of it, when the answer was that his -D selected a class
// of device his machine has none of.

static void backend_ctx_devices_none_reason (hashcat_ctx_t *hashcat_ctx)
{
  const backend_ctx_t  *backend_ctx  = hashcat_ctx->backend_ctx;
  const bridge_ctx_t   *bridge_ctx   = hashcat_ctx->bridge_ctx;
  const user_options_t *user_options = hashcat_ctx->user_options;

  // Nothing was ever discovered, which is a different problem from everything being filtered out and
  // has a different fix. No runtime, no driver, or no permission to reach one.

  if (backend_ctx->physical_devices_cnt == 0)
  {
    event_log_warning (hashcat_ctx, "No OpenCL, CUDA, HIP or Metal device was found at all.");
    event_log_warning (hashcat_ctx, "Run hashcat -I to see what the backends report, and check that a runtime is installed.");
    event_log_warning (hashcat_ctx, NULL);

    return;
  }

  // Devices were found and none survived. Count what was there and how much of it this run's device
  // type filter is responsible for, which is the case that reads as broken hardware.

  // Counted over the physical inventory, not over the device list. Virtualization replaces that list
  // with copies of a single physical device, so the list would report one GPU as sixty-four of them and
  // would not mention the CPU runtime the machine also has, in the middle of a message whose whole job
  // is to describe the machine accurately.

  const int found_total = backend_ctx->physical_devices_cnt;

  int found_cpu = 0;
  int found_gpu = 0;

  int cut_by_type = 0;

  for (int physical_devices_idx = 0; physical_devices_idx < found_total; physical_devices_idx++)
  {
    const cl_device_type opencl_device_type = backend_ctx->physical_devices_type[physical_devices_idx];

    if (opencl_device_type & CL_DEVICE_TYPE_CPU) found_cpu++;
    if (opencl_device_type & CL_DEVICE_TYPE_GPU) found_gpu++;

    if ((backend_ctx->opencl_device_types_filter & opencl_device_type) == 0) cut_by_type++;
  }

  event_log_warning (hashcat_ctx, "%d device(s) were found and none of them is usable for this run.", found_total);

  if ((found_cpu + found_gpu) > 0)
  {
    event_log_warning (hashcat_ctx, "Found: %d CPU, %d GPU.", found_cpu, found_gpu);
  }

  const bool is_virtualized = ((user_options->backend_devices_virtmulti > 1) || (bridge_ctx->enabled == true)) ? true : false;

  // The device type filter is the one worth naming, because -D is the only way a user can silently ask
  // for a class of device that is not present. Under virtualization the filter only ever applied to the
  // host device, so counting the whole inventory against it would be wrong here and that case is
  // answered further down instead.

  if (is_virtualized == false)
  {
    if (cut_by_type == found_total)
    {
      if (user_options->opencl_device_types == NULL)
      {
        event_log_warning (hashcat_ctx, "All of them were excluded by the default device type selection.");
      }
      else
      {
        event_log_warning (hashcat_ctx, "All of them were excluded by -D %s.", user_options->opencl_device_types);
        event_log_warning (hashcat_ctx, "-D 1 is CPU and -D 2 is GPU.");
      }
    }
    else if (user_options->backend_devices != NULL)
    {
      event_log_warning (hashcat_ctx, "Check -d %s, which is what selects among them.", user_options->backend_devices);
    }
  }

  // The reason this function exists. A bridge unit computes but does not feed itself: a backend device
  // generates its candidates. Units without one is the state that used to be reported as no devices at
  // all, which sends the owner of the hardware looking at the hardware.

  if (bridge_ctx->enabled == true)
  {
    const int unit_count = bridge_ctx->get_unit_count (hashcat_ctx, bridge_ctx->platform_context);

    if (unit_count > 0)
    {
      event_log_warning (hashcat_ctx, NULL);
      event_log_warning (hashcat_ctx, "This hash-mode has %d bridge unit(s) ready and nothing left to drive them.", unit_count);
      event_log_warning (hashcat_ctx, "A bridge unit does the computing, and a backend device generates the candidates for it,");
      event_log_warning (hashcat_ctx, "so at least one has to survive. A bridge's own hardware is never selected with -D,");
      event_log_warning (hashcat_ctx, "and on a machine with no GPU no -D is needed at all.");
    }
  }

  if (is_virtualized == true) backend_ctx_devices_none_reason_virthost (hashcat_ctx);

  event_log_warning (hashcat_ctx, NULL);
}

int backend_ctx_devices_init (hashcat_ctx_t *hashcat_ctx)
{
  backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  if (backend_ctx->enabled == false) return 0;

  user_options_t    *user_options  = hashcat_ctx->user_options;
  hc_device_param_t *devices_param = backend_ctx->devices_param;

  backend_ctx->need_adl             = false;
  backend_ctx->need_nvml            = false;
  backend_ctx->need_sysfs_amdgpu    = false;
  backend_ctx->need_sysfs_intelgpu  = false;
  backend_ctx->need_sysfs_cpu       = false;
  backend_ctx->need_iokit           = false;

  int bridge_link_device = 0; // this will only count active device

  int backend_devices_idx = 0; // this will not only count active devices

  int virthost = -1;
  int virthost_finder = user_options->backend_devices_virthost;

  backend_ctx->physical_devices_cnt = 0;

  // CUDA

  backend_ctx->init_phase = BACKEND_PHASE_CUDA;

  backend_ctx_devices_init_cuda (hashcat_ctx, &virthost, &virthost_finder, &backend_devices_idx, &bridge_link_device);

  // HIP

  backend_ctx->init_phase = BACKEND_PHASE_HIP;

  backend_ctx_devices_init_hip (hashcat_ctx, &virthost, &virthost_finder, &backend_devices_idx, &bridge_link_device);

  // Metal

  backend_ctx->init_phase = BACKEND_PHASE_METAL;

  backend_ctx_devices_init_metal (hashcat_ctx, &virthost, &virthost_finder, &backend_devices_idx, &bridge_link_device);

  // OCL

  backend_ctx->init_phase = BACKEND_PHASE_OPENCL;

  backend_ctx_devices_init_opencl (hashcat_ctx, &virthost, &virthost_finder, &backend_devices_idx, &bridge_link_device);

  // What virtualization resolved the host device to, as a backend device number. It stays 0 when no
  // backend claimed the requested number, which means the number is past the end of the physical
  // device list and no device was created at all.

  backend_ctx->backend_devices_virthost = (virthost == -1) ? 0 : (int) user_options->backend_devices_virthost;

  // all devices combined go into backend_* variables

  backend_ctx->backend_devices_cnt    = backend_ctx->cuda_devices_cnt    + backend_ctx->hip_devices_cnt    + backend_ctx->metal_devices_cnt    + backend_ctx->opencl_devices_cnt;
  backend_ctx->backend_devices_active = backend_ctx->cuda_devices_active + backend_ctx->hip_devices_active + backend_ctx->metal_devices_active + backend_ctx->opencl_devices_active;

  #if defined (__APPLE__)
  // disable Metal devices if at least one OpenCL device is enabled
  if (backend_ctx->opencl_devices_active > 0)
  {
    if (backend_ctx->mtl)
    {
      for (int backend_devices_cnt = 0; backend_devices_cnt < backend_ctx->backend_devices_cnt; backend_devices_cnt++)
      {
        hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_cnt];

        if (device_param->is_metal == false) continue;

        // Since we can't match OpenCL with Metal devices (missing PCI ID etc.) and at the same time we have better OpenCL support than Metal support,
        // we disable all Metal devices by default. The user can reactivate them with -d.
        //
        // backend_ctx_devices_init_metal () has already skipped every device the user filtered out, so
        // a device still alive here is either running by default or one that -d named on purpose. Only
        // the first kind is ours to disable, which makes an explicit -d the way back to Metal.

        if (device_param->skipped == true) continue;

        if (user_options->backend_devices != NULL) continue;

        if ((user_options->quiet == false) && (user_options->backend_info == 0))
        {
          event_log_warning (hashcat_ctx, "The device #%d has been disabled as it most likely also exists as an OpenCL device, but it is not possible to automatically map it.", device_param->device_id + 1);
          event_log_warning (hashcat_ctx, "You can use -d %d to use Metal API instead of OpenCL API. In some rare cases this is more stable.", device_param->device_id + 1);
          event_log_warning (hashcat_ctx, NULL);
        }

        device_skip (device_param, NULL);

        backend_ctx->metal_devices_active--;
        backend_ctx->backend_devices_active--;
      }
    }
  }
  #endif

  // find duplicate devices

  //if ((cuda_devices_cnt > 0) && (hip_devices_cnt > 0) && (opencl_devices_cnt > 0))
  //{
    // using force here enables both devices, which is the worst possible outcome
    // many users force by default, so this is not a good idea

    //if (user_options->force == false)
    //{
    backend_ctx_find_alias_devices (hashcat_ctx);

  // an integrated GPU is not worth its startup cost when a discrete GPU is present

  backend_ctx_devices_skip_integrated (hashcat_ctx);
    //{
  //}

  // Last, because it keeps whichever device the passes above left first.

  backend_ctx_devices_stdout_single (hashcat_ctx);

  if (backend_ctx->backend_devices_active == 0)
  {
    // The listing is the exception: it describes the machine, so no device left to run on is an empty
    // listing and not a failure. Taken here rather than further down, because everything below is
    // written for a run and the first of it divides by the number of active devices.
    //
    // Why it came out empty is still worth saying, in the form that does not emit a document.

    if (user_options->backend_info > 0)
    {
      if (user_options->machine_readable == false) backend_ctx_devices_none_reason (hashcat_ctx);

      return 0;
    }

    event_log_error (hashcat_ctx, "No devices found/left.");

    backend_ctx_devices_none_reason (hashcat_ctx);

    return -1;
  }

  // now we can calculate the number of parallel running hook threads based on
  // the number cpu cores and the number of active compute devices
  // unless overwritten by the user

  if (user_options->hook_threads == HOOK_THREADS)
  {
    const u32 processor_count = hc_get_processor_count ();

    const u32 processor_count_cu = CEILDIV (processor_count, backend_ctx->backend_devices_active); // should never reach 0

    user_options->hook_threads = processor_count_cu;
  }

  // additional check to see if the user has chosen a device that is not within the range of available devices (i.e. larger than devices_cnt)

  if (backend_ctx->backend_devices_cnt >= DEVICES_MAX)
  {
    event_log_error (hashcat_ctx, "Illegal use of the --backend-devices parameter because too many backend devices were found (%u).", backend_ctx->backend_devices_cnt);
    event_log_error (hashcat_ctx, "If possible, disable one of your backends to reduce the number of backend devices. For example \"--backend-ignore-cuda\" or \"--backend-ignore-opencl\" .");

    return -1;
  }

  // time or resource intensive operations which we do not run if the corresponding device was skipped by the user

  if (backend_ctx->cuda)
  {
    // instruction test for cuda devices was replaced with fixed values (see above)

    /*
    CUcontext cuda_context;

    if (hc_cuCtxCreate (hashcat_ctx, &cuda_context, CU_CTX_SCHED_BLOCKING_SYNC, device_param->cuda_device) == -1) return -1;

    if (hc_cuCtxSetCurrent (hashcat_ctx, cuda_context) == -1) return -1;

    #define RUN_INSTRUCTION_CHECKS()                                                                                                                                                                                                                      \
      device_param->has_add   = cuda_test_instruction (hashcat_ctx, sm_major, sm_minor, "__global__ void test () { unsigned int r; asm volatile (\"add.cc.u32 %0, 0, 0;\" : \"=r\"(r)); }");                                                              \
      device_param->has_addc  = cuda_test_instruction (hashcat_ctx, sm_major, sm_minor, "__global__ void test () { unsigned int r; asm volatile (\"addc.cc.u32 %0, 0, 0;\" : \"=r\"(r)); }");                                                             \
      device_param->has_sub   = cuda_test_instruction (hashcat_ctx, sm_major, sm_minor, "__global__ void test () { unsigned int r; asm volatile (\"sub.cc.u32 %0, 0, 0;\" : \"=r\"(r)); }");                                                              \
      device_param->has_subc  = cuda_test_instruction (hashcat_ctx, sm_major, sm_minor, "__global__ void test () { unsigned int r; asm volatile (\"subc.cc.u32 %0, 0, 0;\" : \"=r\"(r)); }");                                                             \
      device_param->has_bfe   = cuda_test_instruction (hashcat_ctx, sm_major, sm_minor, "__global__ void test () { unsigned int r; asm volatile (\"bfe.u32 %0, 0, 0, 0;\" : \"=r\"(r)); }");                                                              \
      device_param->has_lop3  = cuda_test_instruction (hashcat_ctx, sm_major, sm_minor, "__global__ void test () { unsigned int r; asm volatile (\"lop3.b32 %0, 0, 0, 0, 0;\" : \"=r\"(r)); }");                                                          \
      device_param->has_shfw  = cuda_test_instruction (hashcat_ctx, sm_major, sm_minor, "__global__ void test () { unsigned int r; asm volatile (\"shf.l.wrap.b32 %0, 0, 0, 0;\" : \"=r\"(r)); }");                                                       \

    if (backend_devices_idx > 0)
    {
      hc_device_param_t *device_param_prev = &devices_param[backend_devices_idx - 1];

      if (is_same_device_type (device_param, device_param_prev) == true)
      {
        device_param->has_add   = device_param_prev->has_add;
        device_param->has_addc  = device_param_prev->has_addc;
        device_param->has_sub   = device_param_prev->has_sub;
        device_param->has_subc  = device_param_prev->has_subc;
        device_param->has_bfe   = device_param_prev->has_bfe;
        device_param->has_lop3  = device_param_prev->has_lop3;
        device_param->has_shfw  = device_param_prev->has_shfw;
      }
      else
      {
        RUN_INSTRUCTION_CHECKS();
      }
    }
    else
    {
      RUN_INSTRUCTION_CHECKS();
    }

    #undef RUN_INSTRUCTION_CHECKS

    if (hc_cuCtxDestroy (hashcat_ctx, cuda_context) == -1) return -1;

    */
  }

  if (backend_ctx->hip)
  {
    // TODO HIP?
    // Maybe all devices supported by hip have these instructions guaranteed?

    for (int backend_devices_cnt = 0; backend_devices_cnt < backend_ctx->backend_devices_cnt; backend_devices_cnt++)
    {
      hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_cnt];

      if (device_param->is_hip == false) continue;

      device_param->has_vadd     = true;
      device_param->has_vaddc    = true;
      device_param->has_vadd_co  = true;
      device_param->has_vaddc_co = true;
      device_param->has_vsub     = true;
      device_param->has_vsubb    = true;
      device_param->has_vsub_co  = true;
      device_param->has_vsubb_co = true;
      device_param->has_vadd3    = true;
      device_param->has_vbfe     = true;
      device_param->has_vperm    = true;
    }
  }

  #if defined (__APPLE__)
  if (backend_ctx->mtl)
  {
    for (int backend_devices_cnt = 0; backend_devices_cnt < backend_ctx->backend_devices_cnt; backend_devices_cnt++)
    {
      hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_cnt];

      if (device_param->is_metal == false) continue;

      if (user_options->backend_info == 0)
      {
        // do not ignore in case -I because user expects a value also for skipped devices

        if (device_param->skipped == true) continue;
      }

      // one-time init metal command-queue

      if (hc_mtlCreateCommandQueue (hashcat_ctx, device_param, device_param->metal_device, &device_param->metal_command_queue) == -1)
      {
        device_skip (device_param, "mtlCreateCommandQueue() failed");

        backend_ctx->metal_devices_active--;
        backend_ctx->backend_devices_active--;

        continue;
      }

      // available device memory
      // This test causes an GPU memory usage spike.
      // In case there are multiple hashcat instances starting at the same time this will cause GPU out of memory errors which otherwise would not exist.
      // We will simply not run it if that device was skipped by the user.

      #define MAX_ALLOC_CHECKS_CNT  8192
      #define MAX_ALLOC_CHECKS_SIZE (64 * 1024 * 1024)

      // On unified memory the device's memory is the system's, and the kernel says how much of it is
      // free, every process counted, which is the figure the other backends get from their runtime.
      // A discrete GPU has no such count and keeps the probe below.

      size_t mem_free = 0;

      if (hc_mtlDeviceMemFree (hashcat_ctx, &mem_free, device_param->metal_device) == 0)
      {
        device_param->device_available_mem        = MIN ((u64) mem_free, device_param->device_global_mem);
        device_param->device_available_mem_source = MEM_SOURCE_RUNTIME;
      }
      else
      {
        device_param->device_available_mem = device_param->device_global_mem - MAX_ALLOC_CHECKS_SIZE;
      }

      // Without that count, walking allocations until one fails is the only measurement left, and
      // anything else is the physical size with a guess subtracted.

      if ((device_param->device_available_mem_source == MEM_SOURCE_UNKNOWN) && (device_param->opencl_device_type & CL_DEVICE_TYPE_GPU) && (device_param->device_host_unified_memory == 0))
      {
        // following the same logic as for OpenCL, explained later

        mtl_mem_t *tmp_device = (mtl_mem_t *) hccalloc (MAX_ALLOC_CHECKS_CNT, sizeof (mtl_mem_t));

        u64 c;

        for (c = 0; c < MAX_ALLOC_CHECKS_CNT; c++)
        {
          if (((c + 1 + 1) * MAX_ALLOC_CHECKS_SIZE) >= device_param->device_global_mem) break;

          // using SHARED by default here, no performance requirements
          if (hc_mtlCreateBuffer (hashcat_ctx, device_param, device_param->metal_device, MAX_ALLOC_CHECKS_SIZE, NULL, &tmp_device[c], MTL_STORAGE_MODE_SHARED) == -1)
          {
            c--;

            break;
          }

          // transfer only a few byte should be enough to force the runtime to actually allocate the memory

          u8 tmp_host[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };

          if (hc_mtlMemcpyHtoD (hashcat_ctx, device_param, device_param->metal_device, device_param->metal_command_queue, tmp_device[c], 0, tmp_host, sizeof (tmp_host)) == -1) break;
          if (hc_mtlMemcpyDtoH (hashcat_ctx, device_param, device_param->metal_device, device_param->metal_command_queue, tmp_host, tmp_device[c], 0, sizeof (tmp_host)) == -1) break;

          if (hc_mtlMemcpyHtoD (hashcat_ctx, device_param, device_param->metal_device, device_param->metal_command_queue, tmp_device[c], MAX_ALLOC_CHECKS_SIZE - sizeof (tmp_host), tmp_host, sizeof (tmp_host)) == -1) break;
          if (hc_mtlMemcpyDtoH (hashcat_ctx, device_param, device_param->metal_device, device_param->metal_command_queue, tmp_host, tmp_device[c], MAX_ALLOC_CHECKS_SIZE - sizeof (tmp_host), sizeof (tmp_host)) == -1) break;
        }

        device_param->device_available_mem = MAX_ALLOC_CHECKS_SIZE;

        if (c > 0)
        {
          device_param->device_available_mem *= c;
        }

        device_param->device_available_mem_source = MEM_SOURCE_PROBE;

        // clean up

        for (c = 0; c < MAX_ALLOC_CHECKS_CNT; c++)
        {
          if (((c + 1 + 1) * MAX_ALLOC_CHECKS_SIZE) >= device_param->device_global_mem) break;

          if (tmp_device[c].buf_ptr != NULL)
          {
            if (hc_mtlReleaseMemObject (hashcat_ctx, device_param, &tmp_device[c]) == -1) return -1;
          }
        }

        hcfree (tmp_device);
      }

      // A unified-memory device shares one pool with the host, so the host-side buffers have to come
      // out of the same figure. For a GPU that is charged exactly further down, against the host total
      // this run actually needs, rather than by halving here: the two are not the same size. -m 8900
      // on a 24 GB card wants 24143 MiB on the device and 513 MiB on the host, so halving gave away
      // eleven gigabytes to cover half of one.
      //
      // A CPU device is different and keeps the halving. Its CL_DEVICE_GLOBAL_MEM_SIZE is the total
      // size of system RAM rather than any measure of what is free, so half of it is standing in for
      // the rest of the machine, not for the host-side buffers.

      if (device_param->opencl_device_type & CL_DEVICE_TYPE_CPU)
      {
        device_param->device_available_mem /= 2;
      }
    }
  }
  #endif // __APPLE__

  if (backend_ctx->ocl)
  {
    for (int backend_devices_cnt = 0; backend_devices_cnt < backend_ctx->backend_devices_cnt; backend_devices_cnt++)
    {
      hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_cnt];

      if (device_param->is_opencl == false) continue;

      if (user_options->backend_info == 0)
      {
        // do not ignore in case -I because user expects a value also for skipped devices

        if (device_param->skipped == true) continue;
      }

      // one-time init opencl context

      /*
      cl_context_properties properties[3];

      properties[0] = CL_CONTEXT_PLATFORM;
      properties[1] = (cl_context_properties) device_param->opencl_platform;
      properties[2] = 0;

      CL_rc = hc_clCreateContext (hashcat_ctx, properties, 1, &device_param->opencl_device, NULL, NULL, &device_param->opencl_context);
      */

      // Virtual devices are clones of ONE physical device, and a cl_program belongs to the context it
      // was built in. So sharing the program, which is what actually costs host memory, is only
      // possible if the clones share the context as well. Everything else stays per clone: its own
      // command queue, its own buffers and its own kernel objects, all created from this context.

      device_param->opencl_context_is_clone = false;

      if (backend_ctx->opencl_program_share == true)
      {
        for (int prev_idx = 0; prev_idx < backend_devices_cnt; prev_idx++)
        {
          hc_device_param_t *prev_param = &backend_ctx->devices_param[prev_idx];

          if (prev_param->is_opencl == false) continue;
          if (prev_param->opencl_context == NULL) continue;
          if (prev_param->opencl_device != device_param->opencl_device) continue;

          device_param->opencl_context = prev_param->opencl_context;
          device_param->opencl_context_is_clone = true;

          break;
        }
      }

      if (device_param->opencl_context_is_clone == true)
      {
        // retained rather than flagged, so every existing release path stays balanced with no
        // ownership bookkeeping anywhere else

        if (hc_clRetainContext (hashcat_ctx, device_param->opencl_context) == -1)
        {
          device_skip (device_param, "clRetainContext() failed");

          backend_ctx->opencl_devices_active--;
          backend_ctx->backend_devices_active--;

          continue;
        }
      }
      else if (hc_clCreateContext (hashcat_ctx, NULL, 1, &device_param->opencl_device, NULL, NULL, &device_param->opencl_context) == -1)
      {
        device_skip (device_param, "clCreateContext() failed");

        backend_ctx->opencl_devices_active--;
        backend_ctx->backend_devices_active--;

        continue;
      }

      // one-time init open command-queue

      if (hc_clCreateCommandQueue (hashcat_ctx, device_param->opencl_context, device_param->opencl_device, CL_QUEUE_PROFILING_ENABLE, &device_param->opencl_command_queue) == -1)
      {
        device_skip (device_param, "clCreateCommandQueue() failed");

        backend_ctx->opencl_devices_active--;
        backend_ctx->backend_devices_active--;

        continue;
      }

      // instruction set
      //
      // This used to run eleven opencl_test_instruction calls per distinct AMD device
      // type. Each one is a clBuildProgram, so that was eleven kernel builds before
      // hashcat had read a single module. Ten of the eleven answers are never read again.
      // HAS_VADD, HAS_VADDC, HAS_VADD_CO, HAS_VADDC_CO, HAS_VSUB_CO and HAS_VSUBB_CO have
      // no reference anywhere in the tree. HAS_VSUB, HAS_VSUBB and HAS_VBFE appear only on
      // commented out lines. HAS_VADD3 guarded a #if in inc_common.cl whose two arms were
      // the same expression, and that is gone now. Those ten get the same fixed values the
      // HIP path below uses.
      //
      // has_vperm is the exception and still has to be asked for. No kernel reads it on
      // this backend, because every HAS_VPERM in OpenCL/ sits behind IS_AMD, which is
      // switched off in inc_vendor.h. The host side does read it: 73 modules use it as a
      // stand in for "is this a recent AMD GPU" when deciding whether to pass -D _unroll.

      if ((device_param->opencl_device_type & CL_DEVICE_TYPE_GPU) && (device_param->opencl_platform_vendor_id == VENDOR_ID_AMD))
      {
        device_param->has_vadd     = true;
        device_param->has_vaddc    = true;
        device_param->has_vadd_co  = true;
        device_param->has_vaddc_co = true;
        device_param->has_vsub     = true;
        device_param->has_vsubb    = true;
        device_param->has_vsub_co  = true;
        device_param->has_vsubb_co = true;
        device_param->has_vadd3    = true;
        device_param->has_vbfe     = true;

        bool probe_vperm = true;

        // the device enumerated just before this one, which is the loop counter. backend_devices_idx
        // is the enumeration total and by now points past the end, so it named the last device rather
        // than the previous one, and copied an answer out of a slot nothing had probed yet

        if (backend_devices_cnt > 0)
        {
          hc_device_param_t *device_param_prev = &devices_param[backend_devices_cnt - 1];

          if (is_same_device_type (device_param, device_param_prev) == true)
          {
            device_param->has_vperm = device_param_prev->has_vperm;

            probe_vperm = false;
          }
        }

        if (probe_vperm == true)
        {
          device_param->has_vperm = opencl_test_instruction (hashcat_ctx, device_param->opencl_context, device_param->opencl_device, "__kernel void test () { uint r1; __asm__ __volatile__ (\"V_PERM_B32 %0, 0, 0, 0;\" : \"=v\"(r1)); }");
        }
      }

      if ((device_param->opencl_device_type & CL_DEVICE_TYPE_GPU) && (device_param->opencl_platform_vendor_id == VENDOR_ID_NV))
      {
        // replaced with fixed values see non time intensive section above

        /*
        #define RUN_INSTRUCTION_CHECKS()                                                                                                                                                                                                          \
          device_param->has_add   = opencl_test_instruction (hashcat_ctx, context, device_param->opencl_device, "__kernel void test () { uint r; asm volatile (\"add.cc.u32 %0, 0, 0;\" : \"=r\"(r)); }");                                        \
          device_param->has_addc  = opencl_test_instruction (hashcat_ctx, context, device_param->opencl_device, "__kernel void test () { uint r; asm volatile (\"addc.cc.u32 %0, 0, 0;\" : \"=r\"(r)); }");                                       \
          device_param->has_sub   = opencl_test_instruction (hashcat_ctx, context, device_param->opencl_device, "__kernel void test () { uint r; asm volatile (\"sub.cc.u32 %0, 0, 0;\" : \"=r\"(r)); }");                                        \
          device_param->has_subc  = opencl_test_instruction (hashcat_ctx, context, device_param->opencl_device, "__kernel void test () { uint r; asm volatile (\"subc.cc.u32 %0, 0, 0;\" : \"=r\"(r)); }");                                       \
          device_param->has_bfe   = opencl_test_instruction (hashcat_ctx, context, device_param->opencl_device, "__kernel void test () { uint r; asm volatile (\"bfe.u32 %0, 0, 0, 0;\" : \"=r\"(r)); }");                                        \
          device_param->has_lop3  = opencl_test_instruction (hashcat_ctx, context, device_param->opencl_device, "__kernel void test () { uint r; asm volatile (\"lop3.b32 %0, 0, 0, 0, 0;\" : \"=r\"(r)); }");                                    \
          device_param->has_shfw  = opencl_test_instruction (hashcat_ctx, context, device_param->opencl_device, "__kernel void test () { uint r; asm volatile (\"shf.l.wrap.b32 %0, 0, 0, 0;\" : \"=r\"(r)); }");                                 \

        if (backend_devices_idx > 0)
        {
          hc_device_param_t *device_param_prev = &devices_param[backend_devices_idx - 1];

          if (is_same_device_type (device_param, device_param_prev) == true)
          {
            device_param->has_add   = device_param_prev->has_add;
            device_param->has_addc  = device_param_prev->has_addc;
            device_param->has_sub   = device_param_prev->has_sub;
            device_param->has_subc  = device_param_prev->has_subc;
            device_param->has_bfe   = device_param_prev->has_bfe;
            device_param->has_lop3  = device_param_prev->has_lop3;
            device_param->has_shfw  = device_param_prev->has_shfw;
          }
          else
          {
            RUN_INSTRUCTION_CHECKS();
          }
        }
        else
        {
          RUN_INSTRUCTION_CHECKS();
        }

        #undef RUN_INSTRUCTION_CHECKS
        */
      }

      // The L2 a build decision may rest on.
      //
      // OpenCL cannot answer this one. CL_DEVICE_GLOBAL_MEM_CACHE_SIZE is something else on every
      // runtime tried: one gives the L1, another a small fraction of the true size, a third gives
      // zero. Believing it would be worse than not asking, because a small answer and no answer look
      // alike. So it is borrowed from the CUDA or HIP view of the same physical device, exactly as
      // device_available_mem is just below, and left unknown when there is nothing to borrow from.

      if (device_param->opencl_device_type & CL_DEVICE_TYPE_GPU)
      {
        if (device_param->opencl_platform_vendor_id == VENDOR_ID_NV)
        {
          for (int cuda_devices_idx = 0; cuda_devices_idx < backend_ctx->cuda_devices_cnt; cuda_devices_idx++)
          {
            const int tmp_backend_devices_idx = backend_ctx->backend_device_from_cuda[cuda_devices_idx];

            hc_device_param_t *tmp_device_param = backend_ctx->devices_param + tmp_backend_devices_idx;

            // Unlike the free memory below, which is measured and only on devices that stay in the
            // run, this attribute is read while enumerating, before anything is skipped. A device
            // left out by -d has still read it and can still lend it, and one that failed before
            // reaching the query has its source left unknown, which is the check that matters.

            if (tmp_device_param->device_l2_cache_source == L2_SOURCE_UNKNOWN) continue;

            if (is_same_device (device_param, tmp_device_param))
            {
              device_param->device_l2_cache_size   = tmp_device_param->device_l2_cache_size;
              device_param->device_l2_cache_source = L2_SOURCE_ALIAS;

              break;
            }
          }
        }
        else if (device_param->opencl_platform_vendor_id == VENDOR_ID_AMD)
        {
          for (int hip_devices_idx = 0; hip_devices_idx < backend_ctx->hip_devices_cnt; hip_devices_idx++)
          {
            const int tmp_backend_devices_idx = backend_ctx->backend_device_from_hip[hip_devices_idx];

            hc_device_param_t *tmp_device_param = backend_ctx->devices_param + tmp_backend_devices_idx;

            if (tmp_device_param->device_l2_cache_source == L2_SOURCE_UNKNOWN) continue;

            if (is_same_device (device_param, tmp_device_param))
            {
              device_param->device_l2_cache_size   = tmp_device_param->device_l2_cache_size;
              device_param->device_l2_cache_source = L2_SOURCE_ALIAS;

              break;
            }
          }
        }
      }

      // available device memory
      // first trying to check if we can get device_available_mem from cuda/hip alias device

      bool updated_device_available_mem = false;

      if (device_param->opencl_device_type & CL_DEVICE_TYPE_GPU)
      {
        if (device_param->opencl_platform_vendor_id == VENDOR_ID_NV)
        {
          if (backend_ctx->cuda_devices_cnt > 0 && backend_ctx->cuda_devices_active > 0)
          {
            for (int cuda_devices_idx = 0; cuda_devices_idx < backend_ctx->cuda_devices_cnt; cuda_devices_idx++)
            {
              const int tmp_backend_devices_idx = backend_ctx->backend_device_from_cuda[cuda_devices_idx];

              hc_device_param_t *tmp_device_param = backend_ctx->devices_param + tmp_backend_devices_idx;


                // A device that was skipped never measured its free memory, so it has nothing to
                // lend. Inheriting from it would hand this device a figure of zero and size its
                // buffers against that.

                if (tmp_device_param->skipped == true) continue;
              if (is_same_device (device_param, tmp_device_param))
              {
                device_param->device_available_mem        = tmp_device_param->device_available_mem;
                device_param->device_available_mem_source = MEM_SOURCE_ALIAS;
                updated_device_available_mem              = true;
                break;
              }
            }
          }
        }
        else if (device_param->opencl_platform_vendor_id == VENDOR_ID_AMD)
        {
          if (backend_ctx->hip_devices_cnt > 0 && backend_ctx->hip_devices_active > 0)
          {
            for (int hip_devices_idx = 0; hip_devices_idx < backend_ctx->hip_devices_cnt; hip_devices_idx++)
            {
              const int tmp_backend_devices_idx = backend_ctx->backend_device_from_hip[hip_devices_idx];

              hc_device_param_t *tmp_device_param = backend_ctx->devices_param + tmp_backend_devices_idx;


                // A device that was skipped never measured its free memory, so it has nothing to
                // lend. Inheriting from it would hand this device a figure of zero and size its
                // buffers against that.

                if (tmp_device_param->skipped == true) continue;
              if (is_same_device (device_param, tmp_device_param))
              {
                device_param->device_available_mem        = tmp_device_param->device_available_mem;
                device_param->device_available_mem_source = MEM_SOURCE_ALIAS;
                updated_device_available_mem              = true;
                break;
              }
            }
          }
        }
        #if defined (__APPLE__)
        else if ((device_param->opencl_platform_vendor_id == VENDOR_ID_APPLE) && (device_param->device_host_unified_memory == 1))
        {
          // On unified memory the device's memory is the system's, so its free memory is the
          // system's, the figure the Metal view of the same GPU reports.

          u64 free_mem = 0;

          if (get_free_memory (&free_mem) == true)
          {
            device_param->device_available_mem        = MIN (free_mem, device_param->device_global_mem);
            device_param->device_available_mem_source = MEM_SOURCE_RUNTIME;
            updated_device_available_mem              = true;
          }
        }
        #endif
      }

      // Still nothing? AMD answers for itself. CL_DEVICE_GLOBAL_FREE_MEMORY_AMD returns two
      // cl_ulong in KILOBYTES - total free, then the largest free block - and it tracks other
      // processes: measured falling by 8 GB while a separate process held 8 GB, and recovering when
      // that process exited. It agrees with hipMemGetInfo to the megabyte on both a consumer XTX and
      // a workstation W7800, across two ROCm versions.
      //
      // Gated on the extension and never on the vendor id, because Mesa's rusticl reports
      // VENDOR_ID_AMD while answering none of the AMD queries.

      if ((updated_device_available_mem == false) && (device_param->has_amd_device_attribute_query == true) && (amd_free_mem_disabled () == false))
      {
        #define CL_DEVICE_GLOBAL_FREE_MEMORY_AMD 0x4039

        cl_ulong free_mem_kb[2] = { 0, 0 };

        if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_GLOBAL_FREE_MEMORY_AMD, sizeof (free_mem_kb), &free_mem_kb, NULL) != -1)
        {
          if (free_mem_kb[0] > 0)
          {
            device_param->device_available_mem        = (u64) free_mem_kb[0] * 1024;
            device_param->device_available_mem_source = MEM_SOURCE_EXTENSION;

            updated_device_available_mem = true;
          }
        }
      }

      // Still nothing? On Linux the xe kernel driver answers for an Intel card itself, counting
      // what other processes hold. The walk below is no substitute there: xe never refuses an
      // allocation, it moves other processes' buffers to system memory to make room. The walk then
      // reports the whole card as free, and the buffers it displaced stay in system memory until
      // their owner runs again.

      #if defined (__linux__)
      if ((updated_device_available_mem == false) && (device_param->opencl_device_type & CL_DEVICE_TYPE_GPU) && (device_param->device_host_unified_memory == 0))
      {
        u64 vram_free = 0;

        if (xe_vram_free (device_param, &vram_free) == true)
        {
          device_param->device_available_mem        = MIN (vram_free, device_param->device_global_mem);
          device_param->device_available_mem_source = MEM_SOURCE_DRM;

          updated_device_available_mem = true;
        }
      }
      #endif

      // Still nothing? A unified-memory device (every OpenCL CPU device, and integrated GPUs
      // their runtime reports as unified) allocates out of system RAM, which the OS does meter:
      // get_free_memory () counts every process, the same authority the Metal and Apple OpenCL
      // paths above already trust. Without it an OpenCL CPU device gets the physical-size guess
      // below, halved and then cut by the desktop estimate again, which refuses memory-heavy
      // attacks on machines that actually have the room.

      if ((updated_device_available_mem == false) && (device_param->device_host_unified_memory == 1))
      {
        u64 free_mem = 0;

        if (get_free_memory (&free_mem) == true)
        {
          device_param->device_available_mem        = MIN (free_mem, device_param->device_global_mem);
          device_param->device_available_mem_source = MEM_SOURCE_RUNTIME;

          updated_device_available_mem = true;
        }
      }

      // if not found ... use old strategy

      if (updated_device_available_mem == false)
      {
        // This test causes an GPU memory usage spike.
        // In case there are multiple hashcat instances starting at the same time this will cause GPU out of memory errors which otherwise would not exist.
        // We will simply not run it if that device was skipped by the user.

        if (device_param->device_global_mem)
        {
          #define MAX_ALLOC_CHECKS_CNT  8192
          #define MAX_ALLOC_CHECKS_SIZE (64 * 1024 * 1024)

          device_param->device_available_mem = device_param->device_global_mem - MAX_ALLOC_CHECKS_SIZE;

          // Reached only when neither a CUDA/HIP twin, the AMD extension nor the xe driver could
          // answer, so the runtime genuinely does not report free memory. Walking allocations until
          // one fails is a measurement; the physical size minus a percentage is not.

          if ((device_param->opencl_device_type & CL_DEVICE_TYPE_GPU) && (device_param->device_host_unified_memory == 0))
          {
            // OK, so the problem here is the following:
            // There's just CL_DEVICE_GLOBAL_MEM_SIZE to ask OpenCL about the total memory on the device,
            // but there's no way to ask for available memory on the device.
            // In combination, most OpenCL runtimes implementation of clCreateBuffer()
            // are doing so called lazy memory allocation on the device.
            // Now, if the user has X11 (or a game or anything that takes a lot of GPU memory)
            // running on the host we end up with an error type of this:
            // clEnqueueNDRangeKernel(): CL_MEM_OBJECT_ALLOCATION_FAILURE
            // The clEnqueueNDRangeKernel() is because of the lazy allocation
            // The best way to workaround this problem is if we would be able to ask for available memory,
            // The idea here is to try to evaluate available memory by allocating it till it errors

            cl_mem *tmp_device = (cl_mem *) hccalloc (MAX_ALLOC_CHECKS_CNT, sizeof (cl_mem));

            // Set when the walk stops on a limit hashcat imposed rather than on the device refusing.
            // What it found then is that limit, not the free memory, so it is not a measurement.

            bool stopped_at_own_ceiling = false;

            u64 c;

            for (c = 0; c < MAX_ALLOC_CHECKS_CNT; c++)
            {
              if (((c + 1 + 1) * MAX_ALLOC_CHECKS_SIZE) >= device_param->device_global_mem) break;

              // work around, for some reason apple opencl can't have buffers larger 2^31
              // typically runs into trap 6
              // maybe 32/64 bit problem affecting size_t?
              // this seems to affect global memory as well no just single allocations
              // this is really ugly, and still in place 2025/06/09
              //  Version.: OpenCL 1.2 (Apr 18 2025 21:45:30)
              //  Driver.Version.: 1.2 (Apr 22 2025 20:11:41)

              // The same 2 GiB kernel-access limit: walking past it here would report memory the
              // device cannot actually be asked to use.

              if ((device_param->opencl_platform_vendor_id == VENDOR_ID_APPLE) && (device_param->is_metal == false))
              {
                if (((c + 1 + 1) * MAX_ALLOC_CHECKS_SIZE) >= 0x7fffffff)
                {
                  stopped_at_own_ceiling = true;

                  break;
                }
              }

              cl_int CL_err;

              OCL_PTR *ocl = (OCL_PTR *) backend_ctx->ocl;

              tmp_device[c] = ocl->clCreateBuffer (device_param->opencl_context, CL_MEM_READ_WRITE, MAX_ALLOC_CHECKS_SIZE, NULL, &CL_err);

              if (CL_err != CL_SUCCESS)
              {
                c--;

                break;
              }

              // transfer only a few byte should be enough to force the runtime to actually allocate the memory

              u8 tmp_host[8];

              if (ocl->clEnqueueReadBuffer  (device_param->opencl_command_queue, tmp_device[c], CL_TRUE, 0, sizeof (tmp_host), tmp_host, 0, NULL, NULL) != CL_SUCCESS) break;
              if (ocl->clEnqueueWriteBuffer (device_param->opencl_command_queue, tmp_device[c], CL_TRUE, 0, sizeof (tmp_host), tmp_host, 0, NULL, NULL) != CL_SUCCESS) break;

              if (ocl->clEnqueueReadBuffer  (device_param->opencl_command_queue, tmp_device[c], CL_TRUE, MAX_ALLOC_CHECKS_SIZE - sizeof (tmp_host), sizeof (tmp_host), tmp_host, 0, NULL, NULL) != CL_SUCCESS) break;
              if (ocl->clEnqueueWriteBuffer (device_param->opencl_command_queue, tmp_device[c], CL_TRUE, MAX_ALLOC_CHECKS_SIZE - sizeof (tmp_host), sizeof (tmp_host), tmp_host, 0, NULL, NULL) != CL_SUCCESS) break;
            }

            device_param->device_available_mem = MAX_ALLOC_CHECKS_SIZE;

            if (c > 0)
            {
              device_param->device_available_mem *= c;
            }

            if (stopped_at_own_ceiling == false)
            {
              device_param->device_available_mem_source = MEM_SOURCE_PROBE;
            }
            else
            {
              device_param->device_available_mem = device_param->device_global_mem - MAX_ALLOC_CHECKS_SIZE;
            }

            // clean up

            int r = 0;

            for (c = 0; c < MAX_ALLOC_CHECKS_CNT; c++)
            {
              if (((c + 1 + 1) * MAX_ALLOC_CHECKS_SIZE) >= device_param->device_global_mem) break;

              if (tmp_device[c] != NULL)
              {
                if (hc_clReleaseMemObjectPtr (hashcat_ctx, &tmp_device[c]) == -1) r = -1;
              }
            }

            hcfree (tmp_device);

            if (r == -1)
            {
              // return -1 here is blocking, to be better evaluated
              //return -1;
            }
          }
        }

        // Charged against the real host total further down instead of halved here, except on a CPU
        // device whose global memory figure is the size of system RAM; see the note on the Metal path.

        if (device_param->opencl_device_type & CL_DEVICE_TYPE_CPU)
        {
          device_param->device_available_mem /= 2;
        }
      }
    }
  }

  // check again to catch error on OpenCL/Metal
  if (backend_ctx->backend_devices_active == 0)
  {
    if (user_options->backend_info > 0)
    {
      if (user_options->machine_readable == false) backend_ctx_devices_none_reason (hashcat_ctx);

      return 0;
    }

    event_log_error (hashcat_ctx, "No devices found/left.");

    backend_ctx_devices_none_reason (hashcat_ctx);

    return -1;
  }

  if (backend_ctx_devices_lost (hashcat_ctx) == -1) return -1;

  // Every session starts from what enumeration found, see backend_session_begin ().

  for (int backend_devices_idx = 0; backend_devices_idx < backend_ctx->backend_devices_cnt; backend_devices_idx++)
  {
    hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

    device_param->device_available_mem_init        = device_param->device_available_mem;
    device_param->device_available_mem_source_init = device_param->device_available_mem_source;
  }

  backend_ctx->target_msec  = TARGET_MSEC;

  backend_ctx->kernel_build_id = KERNEL_BUILD_ID;

  // Read once here rather than once per device per kernel. It is the same answer for all of them, and
  // a benchmark run walks through every hash mode in one process.

  const folder_config_t *folder_config = hashcat_ctx->folder_config;

  char *kernel_dir = NULL;

  hc_asprintf (&kernel_dir, "%s/OpenCL", folder_config->shared_dir);

  if (kernel_shared_chksum (kernel_dir, &backend_ctx->kernel_shared_chksum) == false)
  {
    event_log_error (hashcat_ctx, "%s: %s", kernel_dir, strerror (errno));

    hcfree (kernel_dir);

    return -1;
  }

  hcfree (kernel_dir);

  return 0;
}

void backend_ctx_devices_destroy (hashcat_ctx_t *hashcat_ctx)
{
  backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  if (backend_ctx->enabled == false) return;

  for (u32 opencl_platforms_idx = 0; opencl_platforms_idx < backend_ctx->opencl_platforms_cnt; opencl_platforms_idx++)
  {
    hcfree (backend_ctx->opencl_platforms_devices[opencl_platforms_idx]);
    hcfree (backend_ctx->opencl_platforms_name[opencl_platforms_idx]);
    hcfree (backend_ctx->opencl_platforms_vendor[opencl_platforms_idx]);
    hcfree (backend_ctx->opencl_platforms_version[opencl_platforms_idx]);
  }

  // one-time release context/command-queue from all runtimes

  for (int backend_devices_idx = 0; backend_devices_idx < backend_ctx->backend_devices_cnt; backend_devices_idx++)
  {
    hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

    hcfree (device_param->device_name);

    if (device_param->is_cuda == true)
    {
      if (device_param->cuda_context)
      {
        hc_cuCtxDestroy (hashcat_ctx, device_param->cuda_context);

        device_param->cuda_context = NULL;
      }
    }

    if (device_param->is_hip == true)
    {
      hcfree (device_param->gcnArchName);
    }

    #if defined (__APPLE__)
    if (device_param->is_metal == true)
    {
      if (device_param->metal_command_queue)
      {
        hc_mtlReleaseCommandQueue (hashcat_ctx, device_param, &device_param->metal_command_queue);

        device_param->metal_command_queue = NULL;
      }
    }
    #endif

    if (device_param->is_opencl == true)
    {
      hcfree (device_param->opencl_driver_version);
      hcfree (device_param->opencl_device_version);
      hcfree (device_param->opencl_device_c_version);
      hcfree (device_param->opencl_device_vendor);

      if (device_param->opencl_command_queue)
      {
        // Setup can leave queued buffer fills behind when a device is refused.
        // Finish them before releasing the context and unloading the runtime.

        hc_clFinish (hashcat_ctx, device_param->opencl_command_queue);

        hc_clReleaseCommandQueue (hashcat_ctx, device_param->opencl_command_queue);

        device_param->opencl_command_queue = NULL;
      }

      if (device_param->opencl_context)
      {
        hc_clReleaseContext (hashcat_ctx, device_param->opencl_context);

        device_param->opencl_context = NULL;
      }
    }
  }

  backend_ctx->backend_devices_cnt    = 0;
  backend_ctx->backend_devices_active = 0;
  backend_ctx->cuda_devices_cnt       = 0;
  backend_ctx->cuda_devices_active    = 0;
  backend_ctx->hip_devices_cnt        = 0;
  backend_ctx->hip_devices_active     = 0;
  backend_ctx->metal_devices_cnt      = 0;
  backend_ctx->metal_devices_active   = 0;
  backend_ctx->opencl_devices_cnt     = 0;
  backend_ctx->opencl_devices_active  = 0;

  backend_ctx->need_adl             = false;
  backend_ctx->need_nvml            = false;
  backend_ctx->need_sysfs_amdgpu    = false;
  backend_ctx->need_sysfs_intelgpu  = false;
  backend_ctx->need_sysfs_cpu       = false;
  backend_ctx->need_iokit           = false;
}

// Work out which devices the user should see as ONE thing.
//
// A device is the unit of work: it has its own thread, its own launch, its own tuning and its own
// failure. That is right and it has to stay right, because a launch sized for one device is the only
// launch size that device can use. What is NOT needed is one status line per device.
//
// So the two questions are separated. A group is a set of devices that are the same kind of thing,
// and it exists only for reporting. Nothing about dispatch, tuning or buffers knows it is there.
//
// Outside a bridge every device is its own group and nothing changes. Under a bridge the bridge is
// asked, because only it can tell two units apart: every unit is a virtual device cloned from the
// same physical one, so anything that asks the BACKEND what a device is gets the same answer for all
// of them.
//
// The group is named by its FIRST member, so a group's number is a device number that really exists
// and -d keeps meaning what it always meant.

void backend_ctx_devices_group (hashcat_ctx_t *hashcat_ctx)
{
  backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  if (backend_ctx->enabled == false) return;

  for (int backend_devices_idx = 0; backend_devices_idx < backend_ctx->backend_devices_cnt; backend_devices_idx++)
  {
    hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

    device_param->group_id = backend_devices_idx;

    if (device_param->skipped == true) continue;
    if (device_param->skipped_warning == true) continue;

    if (bridge_active (hashcat_ctx, device_param->bridge_link_device) == false) continue;

    for (int prev_idx = 0; prev_idx < backend_devices_idx; prev_idx++)
    {
      hc_device_param_t *prev_param = &backend_ctx->devices_param[prev_idx];

      if (prev_param->skipped == true) continue;
      if (prev_param->skipped_warning == true) continue;

      if (bridge_same_unit_class (hashcat_ctx, prev_param->bridge_link_device, device_param->bridge_link_device) == false) continue;

      device_param->group_id = prev_param->group_id;

      break;
    }
  }
}

// Whether this device is the first of its group, which is the one that reports for it and the one
// that is autotuned on its behalf.

bool backend_ctx_device_is_group_leader (const hashcat_ctx_t *hashcat_ctx, const int backend_devices_idx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  const hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

  const bool leader = (device_param->group_id == backend_devices_idx) ? true : false;

  return leader;
}

// How many devices the group led by this one holds, and where it ends.

int backend_ctx_device_group_size (const hashcat_ctx_t *hashcat_ctx, const int backend_devices_idx, int *last_idx)
{
  const backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  const hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

  int cnt = 0;

  int last = backend_devices_idx;

  for (int i = backend_devices_idx; i < backend_ctx->backend_devices_cnt; i++)
  {
    const hc_device_param_t *other_param = &backend_ctx->devices_param[i];

    if (other_param->skipped == true) continue;
    if (other_param->skipped_warning == true) continue;
    if (other_param->group_id != device_param->group_id) continue;

    cnt++;

    last = i;
  }

  if (last_idx != NULL) *last_idx = last;

  return cnt;
}

// Whether a device lists the way to run named by module_tune at this many candidates or more, see
// module_tune_variants (). Its buffers were sized for its own list, so that is where another device's
// pick can go.

static bool backend_tune_variant_fits (hashcat_ctx_t *hashcat_ctx, const hc_device_param_t *device_param, const u32 module_tune, const u32 kernel_accel)
{
  const hashconfig_t         *hashconfig         = hashcat_ctx->hashconfig;
  const hashes_t             *hashes             = hashcat_ctx->hashes;
  const module_ctx_t         *module_ctx         = hashcat_ctx->module_ctx;
  const user_options_t       *user_options       = hashcat_ctx->user_options;
  const user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  tune_variant_t variants[TUNE_VARIANTS_MAX];

  const u32 variants_cnt = module_ctx->module_tune_variants (hashconfig, user_options, user_options_extra, hashes, device_param, variants, TUNE_VARIANTS_MAX);

  for (u32 i = 0; i < variants_cnt; i++)
  {
    if (variants[i].module_tune != module_tune) continue;

    if (variants[i].kernel_accel >= kernel_accel) return true;
  }

  return false;
}

void backend_ctx_devices_sync_tuning (hashcat_ctx_t *hashcat_ctx)
{
  backend_ctx_t   *backend_ctx  = hashcat_ctx->backend_ctx;
  hashconfig_t    *hashconfig   = hashcat_ctx->hashconfig;
  module_ctx_t    *module_ctx   = hashcat_ctx->module_ctx;

  if (backend_ctx->enabled == false) return;

  // Only a group's leader was autotuned, so its answer is what the rest of the group has. This is not
  // an alignment for tidiness the way the pass below is: without it a member has no tuning at all.
  //
  // Clamped for the same reason the pass below clamps. kernel_accel_max is not a property of the
  // hardware, it is what survived that device's own memory sizing, and launching over buffers that
  // were allocated for a smaller number is an out of bounds launch rather than an uneven one.
  //
  // The thread count is clamped against the member's own ceiling for exactly that reason as well.
  // Two devices can be the same class and still size differently, because is_same_device_type ()
  // deliberately ignores memory, and a card driving a display has less of it. Where the sizing loop
  // could not fit even the minimum accelerator it lowered that device's kernel_threads_max, so the
  // leader's higher count would launch over buffers shaped for fewer threads.
  //
  // kernel_loops needs no clamp. Nothing in the memory sizing touches kernel_loops_max, and its other
  // inputs are -u and a tuning database entry keyed on the device name and type, both of which are
  // part of what makes two devices the same class in the first place.

  for (int backend_devices_idx = 0; backend_devices_idx < backend_ctx->backend_devices_cnt; backend_devices_idx++)
  {
    hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

    if (device_param->skipped == true) continue;
    if (device_param->skipped_warning == true) continue;

    if (device_param->group_id == backend_devices_idx) continue;

    const hc_device_param_t *leader_param = &backend_ctx->devices_param[device_param->group_id];

    if (leader_param->skipped == true) continue;
    if (leader_param->skipped_warning == true) continue;

    device_param->kernel_accel   = MIN (leader_param->kernel_accel, device_param->kernel_accel_max);
    device_param->kernel_loops   = leader_param->kernel_loops;
    device_param->kernel_threads = MIN (leader_param->kernel_threads, device_param->kernel_threads_max);

    device_param->sweep_group_tuned = leader_param->sweep_group_tuned;
    device_param->sweep_group_cnt   = leader_param->sweep_group_cnt;

    device_param->hardware_power = bridge_active (hashcat_ctx, device_param->bridge_link_device) ? bridge_workitem_multiple (hashcat_ctx, device_param->bridge_link_device)
                                 : ((hashconfig->opts_type & OPTS_TYPE_MP_MULTI_DISABLE)     ? 1 : device_param->device_processors)
                                 * ((hashconfig->opts_type & OPTS_TYPE_THREAD_MULTI_DISABLE) ? 1 : device_param->kernel_threads);

    device_param->kernel_power = device_param->hardware_power * device_param->kernel_accel;
  }

  for (int backend_devices_cnt_src = 0; backend_devices_cnt_src < backend_ctx->backend_devices_cnt; backend_devices_cnt_src++)
  {
    hc_device_param_t *device_param_src = &backend_ctx->devices_param[backend_devices_cnt_src];

    if (device_param_src->skipped == true) continue;
    if (device_param_src->skipped_warning == true) continue;

    for (int backend_devices_cnt_dst = backend_devices_cnt_src + 1; backend_devices_cnt_dst < backend_ctx->backend_devices_cnt; backend_devices_cnt_dst++)
    {
      hc_device_param_t *device_param_dst = &backend_ctx->devices_param[backend_devices_cnt_dst];

      if (device_param_dst->skipped == true) continue;
      if (device_param_dst->skipped_warning == true) continue;

      if (is_same_device_type (device_param_src, device_param_dst) == false) continue;

      // A bridge is wired up as one virtual backend device per unit, so the test above sees a single
      // device however many units are behind it. It cannot tell two units apart and it cannot tell
      // two units together either, so it must not be the thing that decides here.
      //
      // Bridge units are not interchangeable in general: they can differ in width and in speed, and
      // each has already been tuned on its own by the time this runs. But a box full of IDENTICAL
      // cards is the ordinary case, and leaving those unaligned is visible, neighbouring units
      // running different batch sizes for no reason a user can see.
      //
      // So ask the BRIDGE whether the two units are the same kind of thing. It knows, and it knows
      // exactly rather than by inference from a driver API.

      if (bridge_active (hashcat_ctx, device_param_src->bridge_link_device) == true)
      {
        if (bridge_same_unit_class (hashcat_ctx, device_param_src->bridge_link_device, device_param_dst->bridge_link_device) == false) continue;
      }

      // Aligning two units must never raise one above what its own buffers can hold.
      //
      // kernel_accel_max is not a property of the unit, it is what survived that device's memory
      // sizing, and two identical devices can end up with different values when the host ran short
      // part way through setting them up. Copying the source's accel across then launches over buffers that
      // were allocated for a smaller one, which surfaces as CL_INVALID_VALUE from clEnqueueCopyBuffer
      // and, on a bridge, as a send of more candidates than were ever staged.
      //
      // So clamp. A unit held below its siblings is not identical to them in any way that matters, and
      // an uneven batch size is a far better outcome than an out of bounds launch. kernel_threads_max
      // comes out of the same sizing and is clamped for the same reason. kernel_loops is not, because
      // nothing in the sizing lowers kernel_loops_max.

      // A module that runs its kernels in one of several ways picks one per device, and kernel_accel
      // only holds together with the way it was picked for. So the way travels with the count, and
      // only to a device that lists it at that count or more. Anywhere else the device keeps its own
      // pick, because the count alone could ask for more memory than its buffers hold.

      if (module_ctx->module_tune_variants != MODULE_DEFAULT)
      {
        if (backend_tune_variant_fits (hashcat_ctx, device_param_dst, device_param_src->kernel_param.module_tune, device_param_src->kernel_accel) == false) continue;

        device_param_dst->kernel_param.module_tune = device_param_src->kernel_param.module_tune;

        device_param_dst->kernel_loop_phases = device_param_src->kernel_loop_phases;
        device_param_dst->kernel_loop_lanes  = device_param_src->kernel_loop_lanes;
      }

      // The group size is aligned first, because the accel ceiling below depends on it.

      const u32 kernel_threads_aligned = MIN (device_param_src->kernel_threads, device_param_dst->kernel_threads_max);

      // kernel_accel_max is not a ceiling on its own. The memory sizing above arrived at it together
      // with kernel_threads_max, and what it sized the buffers for is the product: a launch holds
      // device_processors * kernel_threads_max * kernel_accel_max work items. Autotune then settles
      // on its own group size, and the accel that fits those same buffers moves inversely with it.
      //
      // Clamping against the bare kernel_accel_max therefore cut any device whose autotune chose
      // fewer threads than the sizing had assumed. Two identical RTX 4090s came out of MD4 running
      // Accel:2968 Thr:64 and Accel:212 Thr:64, a factor of 14 apart in batch size, which is the
      // same factor by which 64 threads is below the 896 the sizing used. The leader was right: at
      // 64 threads its buffers really do hold 2968. The follower was clamped to a number that only
      // ever applied at 896.
      //
      // Two shapes keep accel out of that product, and for them the ceiling is kernel_accel_max as
      // it stands: a mode with OPTS_TYPE_THREAD_MULTI_DISABLE is sized with one thread rather than
      // kernel_threads_max, and a bridged device is sized against its own unit width instead.

      u32 kernel_accel_ceiling = device_param_dst->kernel_accel_max;

      const bool threads_size_the_buffers = ((hashconfig->opts_type & OPTS_TYPE_THREAD_MULTI_DISABLE) == 0) && (bridge_active (hashcat_ctx, device_param_dst->bridge_link_device) == false);

      if ((threads_size_the_buffers == true) && (kernel_threads_aligned > 0) && (device_param_dst->kernel_threads_max > 0))
      {
        const u64 workitems_sized = (u64) device_param_dst->kernel_accel_max * (u64) device_param_dst->kernel_threads_max;

        kernel_accel_ceiling = (u32) (workitems_sized / kernel_threads_aligned);
      }

      device_param_dst->kernel_accel   = MIN (device_param_src->kernel_accel, kernel_accel_ceiling);
      device_param_dst->kernel_loops   = device_param_src->kernel_loops;
      device_param_dst->kernel_threads = kernel_threads_aligned;

      device_param_dst->sweep_group_tuned = device_param_src->sweep_group_tuned;
      device_param_dst->sweep_group_cnt   = device_param_src->sweep_group_cnt;

      const u32 hardware_power = bridge_active (hashcat_ctx, device_param_dst->bridge_link_device) ? bridge_workitem_multiple (hashcat_ctx, device_param_dst->bridge_link_device)
                               : ((hashconfig->opts_type & OPTS_TYPE_MP_MULTI_DISABLE)     ? 1 : device_param_dst->device_processors)
                               * ((hashconfig->opts_type & OPTS_TYPE_THREAD_MULTI_DISABLE) ? 1 : device_param_dst->kernel_threads);

      device_param_dst->hardware_power = hardware_power;

      const u32 kernel_power = device_param_dst->hardware_power * device_param_dst->kernel_accel;

      device_param_dst->kernel_power = kernel_power;
    }
  }

  // bridge overrides everything

  if (hashconfig->bridge_type)
  {
    for (int backend_devices_cnt = 0; backend_devices_cnt < backend_ctx->backend_devices_cnt; backend_devices_cnt++)
    {
      hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_cnt];

      if (device_param->skipped == true) continue;
      if (device_param->skipped_warning == true) continue;

      const u32 workitem_count = bridge_workitem_count (hashcat_ctx, device_param->bridge_link_device);

      // A launch smaller than the advertised count used to be worth warning about, back when that
      // count WAS the launch size and anything below it meant something had gone wrong. Autotune now
      // searches the range below it deliberately, and on a slow hash the answer it settles on is a
      // small fraction of the maximum: on a slow salt the answer can be a single wave against an
      // advertised count in the thousands. Warning there flags correct behaviour, and the chosen
      // size is already on the status line as Batch, so the diagnostic is not lost.

      // the advertised count is a maximum the bridge cannot be asked to exceed, not a figure it
      // demands, so cap rather than assign. Assigning is what used to launch over buffers sized
      // for a different accel, which is how a -n below the bridge's count turned into an out of
      // bounds access. With the accel derived above, kernel_power already lands on the advertised
      // count and this only bites when something else moved it.

      if (workitem_count == 0) continue;

      if (device_param->kernel_power > (u64) workitem_count) device_param->kernel_power = workitem_count;

      // Round down to a whole multiple. A partial one holds the whole device for the duration of a full
      // one, so the remainder buys nothing and costs the candidates it displaced.

      const u32 multiple = bridge_workitem_multiple (hashcat_ctx, device_param->bridge_link_device);

      if (multiple > 1) device_param->kernel_power = MAX ((device_param->kernel_power / multiple) * multiple, (u64) multiple);
    }
  }
}

// Put back the tuning the previous round measured, and say whether there was one to put back.
//
// run_cracker saves kernel_accel, kernel_loops and kernel_threads and then zeroes them on its way out
// of every round, so a round that wants to skip autotune has the numbers waiting but only if a round
// really ran before it since backend_session_begin (). A session restored into the middle of a queue
// has not run one, and a device that was skipped for part of the run has not either, so it returns
// false there and the caller measures as usual.
//
// hardware_power and kernel_power are recomputed here rather than saved, exactly as autotune computes
// them, because kernel_threads is what they are derived from and that is one of the three.

bool backend_ctx_devices_tuning_restore (hashcat_ctx_t *hashcat_ctx)
{
  backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;
  hashconfig_t  *hashconfig  = hashcat_ctx->hashconfig;

  if (backend_ctx->enabled == false) return false;

  // Nothing is written until every device has been checked. A partial restore would leave some devices
  // tuned and the rest at zero, and a device at zero does not launch at all.

  for (int backend_devices_idx = 0; backend_devices_idx < backend_ctx->backend_devices_cnt; backend_devices_idx++)
  {
    const hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

    if (device_param->skipped == true) continue;
    if (device_param->skipped_warning == true) continue;

    if (device_param->kernel_accel_prev   == 0) return false;
    if (device_param->kernel_loops_prev   == 0) return false;
    if (device_param->kernel_threads_prev == 0) return false;

    // The previous answer was fitted inside the bounds of the round that measured it. A round whose
    // own bounds differ is a different question, so it measures rather than inheriting an answer that
    // may sit outside its own loop axis. A mask queue recomputes kernel_loops_max from the round's
    // amplifier count, which is what moves when the mask length does.

    if (device_param->kernel_loops_min_prev != device_param->kernel_loops_min) return false;
    if (device_param->kernel_loops_max_prev != device_param->kernel_loops_max) return false;
  }

  for (int backend_devices_idx = 0; backend_devices_idx < backend_ctx->backend_devices_cnt; backend_devices_idx++)
  {
    hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

    if (device_param->skipped == true) continue;
    if (device_param->skipped_warning == true) continue;

    device_param->kernel_accel   = device_param->kernel_accel_prev;
    device_param->kernel_loops   = device_param->kernel_loops_prev;
    device_param->kernel_threads = device_param->kernel_threads_prev;

    const u32 hardware_power = bridge_active (hashcat_ctx, device_param->bridge_link_device) ? bridge_workitem_multiple (hashcat_ctx, device_param->bridge_link_device)
                             : ((hashconfig->opts_type & OPTS_TYPE_MP_MULTI_DISABLE)     ? 1 : device_param->device_processors)
                             * ((hashconfig->opts_type & OPTS_TYPE_THREAD_MULTI_DISABLE) ? 1 : device_param->kernel_threads);

    device_param->hardware_power = hardware_power;

    const u32 kernel_power = device_param->hardware_power * device_param->kernel_accel;

    device_param->kernel_power = kernel_power;
  }

  return true;
}

void backend_ctx_devices_update_power (hashcat_ctx_t *hashcat_ctx)
{
  backend_ctx_t        *backend_ctx         = hashcat_ctx->backend_ctx;
  status_ctx_t         *status_ctx          = hashcat_ctx->status_ctx;
  user_options_extra_t *user_options_extra  = hashcat_ctx->user_options_extra;
  user_options_t       *user_options        = hashcat_ctx->user_options;

  if (backend_ctx->enabled == false) return;

  // hardware_power_all is summed again here, from the same tuned hardware_power that get_power () puts
  // over it. The sum backend_session_begin () made counts every device at kernel_threads_max, and once
  // autotune picks fewer threads the shares of a short keyspace add up to less than the keyspace: at
  // 448 of 896 threads, to half of it.

  u32 kernel_power_all   = 0;
  u32 hardware_power_all = 0;

  for (int backend_devices_idx = 0; backend_devices_idx < backend_ctx->backend_devices_cnt; backend_devices_idx++)
  {
    hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

    if (device_param->skipped == true) continue;
    if (device_param->skipped_warning == true) continue;

    kernel_power_all   += device_param->kernel_power;
    hardware_power_all += device_param->hardware_power;
  }

  backend_ctx->kernel_power_all   = kernel_power_all;
  backend_ctx->hardware_power_all = hardware_power_all;

  /*
   * Inform user about possible slow speeds
   */

  if (user_options_extra->wordlist_mode == WL_MODE_MASK)
  {
    if (status_ctx->words_base < kernel_power_all)
    {
      if (user_options->quiet == false)
      {
        clear_prompt (hashcat_ctx);

        event_log_advice (hashcat_ctx, "The wordlist or mask that you are using is too small.");
        event_log_advice (hashcat_ctx, "This means that hashcat cannot use the full parallel power of your device(s).");
        event_log_advice (hashcat_ctx, "Hashcat is expecting at least %" PRIu64 " base words but only got %.1f%% of that.", backend_ctx->kernel_power_all, (100.f * (float) status_ctx->words_base) / backend_ctx->kernel_power_all);
        event_log_advice (hashcat_ctx, "Unless you supply more work, your cracking speed will drop.");
        event_log_advice (hashcat_ctx, "For tips on supplying more work, see: https://hashcat.net/faq/morework");
        event_log_advice (hashcat_ctx, NULL);
      }
    }
  }
}

void backend_ctx_devices_kernel_loops (hashcat_ctx_t *hashcat_ctx)
{
  combinator_ctx_t     *combinator_ctx      = hashcat_ctx->combinator_ctx;
  hashconfig_t         *hashconfig          = hashcat_ctx->hashconfig;
  hashes_t             *hashes              = hashcat_ctx->hashes;
  mask_ctx_t           *mask_ctx            = hashcat_ctx->mask_ctx;
  backend_ctx_t        *backend_ctx         = hashcat_ctx->backend_ctx;
  straight_ctx_t       *straight_ctx        = hashcat_ctx->straight_ctx;
  user_options_t       *user_options        = hashcat_ctx->user_options;
  user_options_extra_t *user_options_extra  = hashcat_ctx->user_options_extra;

  if (backend_ctx->enabled == false) return;

  for (int backend_devices_idx = 0; backend_devices_idx < backend_ctx->backend_devices_cnt; backend_devices_idx++)
  {
    hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

    if (device_param->skipped == true) continue;
    if (device_param->skipped_warning == true) continue;

    device_param->kernel_loops_min = device_param->kernel_loops_min_sav;
    device_param->kernel_loops_max = device_param->kernel_loops_max_sav;

    if (device_param->kernel_loops_min < device_param->kernel_loops_max)
    {
      u64 innerloop_cnt = 0;

      if (hashconfig->attack_exec == ATTACK_EXEC_INSIDE_KERNEL)
      {
        if (user_options->slow_candidates == true)
        {
          innerloop_cnt = 1;
        }
        else
        {
          if      (user_options_extra->attack_kern == ATTACK_KERN_STRAIGHT)  innerloop_cnt = MIN (KERNEL_RULES, straight_ctx->kernel_rules_cnt);
          else if (user_options_extra->attack_kern == ATTACK_KERN_COMBI)     innerloop_cnt = MIN (KERNEL_COMBS, combinator_ctx->combs_cnt);
          else if (user_options_extra->attack_kern == ATTACK_KERN_BF)        innerloop_cnt = MIN (KERNEL_BFS,   mask_ctx->bfs_cnt);

          // The device engine applying the rules itself has the same inner loop as a straight attack and
          // takes the same answer. Leaving it out left the ceiling at KERNEL_RULES whatever the ruleset
          // held, so autotune fitted a loop axis that runs past the last rule and spent the rest of the
          // budget on an accel far below the one the same ruleset gets in -a 0.

          else if ((user_options_extra->attack_kern == ATTACK_KERN_PCFG) && (pcfg_dev_rules (user_options) == 1)) innerloop_cnt = MIN (KERNEL_RULES, straight_ctx->kernel_rules_cnt);
        }
      }
      else
      {
        innerloop_cnt = hashes->salts_buf[0].salt_iter;
      }

      if ((innerloop_cnt >= device_param->kernel_loops_min) &&
          (innerloop_cnt <= device_param->kernel_loops_max))
      {
        device_param->kernel_loops_max = innerloop_cnt;
      }
    }
  }
}

static int get_cuda_kernel_wgs (hashcat_ctx_t *hashcat_ctx, CUfunction function, u32 *result)
{
  int max_threads_per_block;

  if (hc_cuFuncGetAttribute (hashcat_ctx, &max_threads_per_block, CU_FUNC_ATTRIBUTE_MAX_THREADS_PER_BLOCK, function) == -1) return -1;

  *result = (u32) max_threads_per_block;

  return 0;
}

static int get_cuda_kernel_local_mem_size (hashcat_ctx_t *hashcat_ctx, CUfunction function, u64 *result)
{
  int shared_size_bytes;

  if (hc_cuFuncGetAttribute (hashcat_ctx, &shared_size_bytes, CU_FUNC_ATTRIBUTE_SHARED_SIZE_BYTES, function) == -1) return -1;

  *result = (u64) shared_size_bytes;

  return 0;
}

static int get_hip_kernel_wgs (hashcat_ctx_t *hashcat_ctx, hipFunction_t function, u32 *result)
{
  int max_threads_per_block;

  if (hc_hipFuncGetAttribute (hashcat_ctx, &max_threads_per_block, HIP_FUNC_ATTRIBUTE_MAX_THREADS_PER_BLOCK, function) == -1) return -1;

  *result = (u32) max_threads_per_block;

  return 0;
}

static int get_hip_kernel_local_mem_size (hashcat_ctx_t *hashcat_ctx, hipFunction_t function, u64 *result)
{
  int shared_size_bytes;

  if (hc_hipFuncGetAttribute (hashcat_ctx, &shared_size_bytes, HIP_FUNC_ATTRIBUTE_SHARED_SIZE_BYTES, function) == -1) return -1;

  *result = (u64) shared_size_bytes;

  return 0;
}

// The work groups of the given size that all SMs hold at once, one wave of a launch, from CUDA's
// occupancy calculator, with the dynamic shared memory the launch passes. 0 on other backends.
// HIP has a calculator as well, but on a Radeon Pro W7800 it gave a wave of 175 work groups where
// the launch times step at 350, also with the physical compute unit count, so HIP is left out.

static u32 backend_kernel_wave (hashcat_ctx_t *hashcat_ctx, const hashconfig_t *hashconfig, const hc_device_param_t *device_param, const hc_dev_kern_t slot, const u32 threads)
{
  if (device_param->is_cuda == false) return 0;

  const size_t dynamic_shared_mem = ((hashconfig->opts_type & OPTS_TYPE_DYNAMIC_SHARED) != 0) ? device_param->kernel_dynamic_local_mem_size[slot] : 0;

  int groups = 0;

  if (hc_cuOccupancyMaxActiveBlocksPerMultiprocessor (hashcat_ctx, &groups, device_param->cuda_function[slot], (int) threads, dynamic_shared_mem) == -1) return 0;

  if (groups <= 0) return 0;

  const u32 wave = (u32) groups * device_param->device_processors;

  return wave;
}

#if defined (__APPLE__)
static int get_metal_kernel_wgs (hashcat_ctx_t *hashcat_ctx, mtl_pipeline pipeline, u32 *result)
{
  return hc_mtlGetMaxTotalThreadsPerThreadgroup (hashcat_ctx, pipeline, result);
}

static int get_metal_kernel_preferred_wgs_multiple (hashcat_ctx_t *hashcat_ctx, mtl_pipeline pipeline, u32 *result)
{
  return hc_mtlGetThreadExecutionWidth (hashcat_ctx, pipeline, result);
}

static int get_metal_kernel_local_mem_size (hashcat_ctx_t *hashcat_ctx, mtl_pipeline pipeline, u64 *result)
{
  return hc_mtlGetStaticThreadgroupMemoryLength (hashcat_ctx, pipeline, (unsigned int *) result);
}
#endif

static int get_opencl_kernel_wgs (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, cl_kernel kernel, u32 *result)
{
  user_options_t *user_options = hashcat_ctx->user_options;

  size_t work_group_size = 0;

  if (hc_clGetKernelWorkGroupInfo (hashcat_ctx, kernel, device_param->opencl_device, CL_KERNEL_WORK_GROUP_SIZE, sizeof (work_group_size), &work_group_size, NULL) == -1) return -1;

  u32 kernel_threads = (u32) work_group_size;

  size_t compile_work_group_size[3] = { 0, 0, 0 };

  if (hc_clGetKernelWorkGroupInfo (hashcat_ctx, kernel, device_param->opencl_device, CL_KERNEL_COMPILE_WORK_GROUP_SIZE, sizeof (compile_work_group_size), &compile_work_group_size, NULL) == -1) return -1;

  const size_t cwgs_total = compile_work_group_size[0] * compile_work_group_size[1] * compile_work_group_size[2];

  if (cwgs_total > 0)
  {
    if (kernel_threads < cwgs_total)
    {
      // Very likely some bug, because the runtime was unable to follow our requirement to run N threads guaranteed on this kernel
      if (user_options->machine_readable == false)
      {
        event_log_warning (hashcat_ctx, "* Device #%u: Runtime returned CL_KERNEL_WORK_GROUP_SIZE=%d, but CL_KERNEL_COMPILE_WORK_GROUP_SIZE=%d. Use -T%d if you run into problems.", device_param->device_id + 1, (int) kernel_threads, (int) cwgs_total, (int) kernel_threads);
      }
    }

    kernel_threads = cwgs_total;
  }

  // The clamp is required because our device_maxworkgroup_size respects the 1-dimension limit, and cwgs does not
  *result = MIN (kernel_threads, device_param->device_maxworkgroup_size);

  return 0;
}

static int get_opencl_kernel_preferred_wgs_multiple (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, cl_kernel kernel, u32 *result)
{
  size_t preferred_work_group_size_multiple = 0;

  if (hc_clGetKernelWorkGroupInfo (hashcat_ctx, kernel, device_param->opencl_device, CL_KERNEL_PREFERRED_WORK_GROUP_SIZE_MULTIPLE, sizeof (preferred_work_group_size_multiple), &preferred_work_group_size_multiple, NULL) == -1) return -1;

  *result = (u32) preferred_work_group_size_multiple;

  return 0;
}

static int get_opencl_kernel_local_mem_size (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, cl_kernel kernel, u64 *result)
{
  cl_ulong local_mem_size = 0;

  if (hc_clGetKernelWorkGroupInfo (hashcat_ctx, kernel, device_param->opencl_device, CL_KERNEL_LOCAL_MEM_SIZE, sizeof (local_mem_size), &local_mem_size, NULL) == -1) return -1;

  *result = local_mem_size;

  return 0;
}

static int get_opencl_kernel_dynamic_local_mem_size (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, cl_kernel kernel, u64 *result)
{
  cl_ulong dynamic_local_mem_size = 0;

  if (hc_clGetKernelWorkGroupInfo (hashcat_ctx, kernel, device_param->opencl_device, CL_KERNEL_LOCAL_MEM_SIZE, sizeof (dynamic_local_mem_size), &dynamic_local_mem_size, NULL) == -1) return -1;

  // unknown how to query this information in OpenCL
  // we therefore reset to zero
  // the above call to hc_clGetKernelWorkGroupInfo() is just to avoid compiler warnings

  dynamic_local_mem_size = 0;

  *result = dynamic_local_mem_size;

  return 0;
}

// Which of a device's four programs a lookup is about. They are built from different sources with
// different options, so a clone may reuse one and have to build another.

// The program an earlier clone of this same physical device already built, or NULL when there is
// none to take.
//
// A cl_program is the expensive object: a runtime that compiles at startup keeps the whole module
// behind it, which measures at about 165 MiB per program however warm the on-disk cache is. Virtual
// devices on one physical device build byte-identical programs, so N of them pay that N times for
// nothing. The two checksums are hashcat's own kernel cache keys, which is exactly the question
// "would these two builds produce the same file", so agreeing on them is what makes a program
// interchangeable.
//
// The handle is retained rather than tracked, so every release path already in the tree stays
// balanced and none of them has to learn about sharing.

static cl_program opencl_program_borrow (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const int backend_devices_idx, const hc_dev_program_t slot)
{
  backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  if (backend_ctx->opencl_program_share == false) return NULL;
  if (device_param->is_opencl == false) return NULL;

  for (int prev_idx = 0; prev_idx < backend_devices_idx; prev_idx++)
  {
    hc_device_param_t *prev_param = &backend_ctx->devices_param[prev_idx];

    if (prev_param->skipped == true) continue;
    if (prev_param->skipped_warning == true) continue;
    if (prev_param->is_opencl == false) continue;
    if (prev_param->opencl_context != device_param->opencl_context) continue;

    const char *key = (slot == HC_DEV_PROGRAM_MAIN) ? device_param->opencl_chksum : device_param->opencl_chksum_amp_mp;

    const char *prev_key = (slot == HC_DEV_PROGRAM_MAIN) ? prev_param->opencl_chksum : prev_param->opencl_chksum_amp_mp;

    if (strcmp (key, prev_key) != 0) continue;

    cl_program program = prev_param->opencl_program[slot];

    if (program == NULL) continue;

    if (hc_clRetainProgram (hashcat_ctx, program) == -1) return NULL;

    return program;
  }

  return NULL;
}

// The one test for whether a build is needed, so the wrapper below and the body agree.

static bool kernel_is_cached (const char *cached_file, const bool cache_disable)
{
  if (cache_disable == true) return false;

  if (hc_path_read (cached_file) == false) return false;

  if (hc_path_is_empty (cached_file) == true) return false;

  return true;
}

// Which device compiles a given kernel binary, and what the others do meanwhile.
//
// Devices that derive the same cache file name are the same class: the name carries the device, the
// driver, the attack and a digest of the source, so they would compile byte identical output. Only
// one of them needs to. The first to arrive claims the name and builds it; any other that arrives
// while it is still building waits, and then loads what the builder wrote.
//
// While device setup runs on one thread this claim is always uncontended, because the builder has
// finished and written the file before the next device looks for it, so the next device finds a
// cache hit and never reaches here. The wait exists for when that loop is threaded, where every
// device of a class reaches the build decision at once. Without it they would all compile the same
// kernel and all write one file at once.

static kernel_build_t *kernel_build_find (backend_ctx_t *backend_ctx, const char *cached_file)
{
  for (int i = 0; i < backend_ctx->kernel_builds_cnt; i++)
  {
    kernel_build_t *build = &backend_ctx->kernel_builds[i];

    if (strcmp (build->cached_file, cached_file) == 0) return build;
  }

  return NULL;
}

// Returns true when this device is the one that has to build. A false return means another device
// has already finished it, and out_failed says whether that attempt succeeded.

static bool kernel_build_claim (hashcat_ctx_t *hashcat_ctx, const char *cached_file, bool *out_failed)
{
  backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  *out_failed = false;

  if (backend_ctx->kernel_builds == NULL) return true;

  hc_thread_mutex_lock (backend_ctx->mux_kernel_build);

  kernel_build_t *build = kernel_build_find (backend_ctx, cached_file);

  if (build == NULL)
  {
    if (backend_ctx->kernel_builds_cnt == (DEVICES_MAX * KERNEL_BUILDS_PER_DEVICE))
    {
      // more distinct kernels than the table was sized for. Building it here is always correct, it
      // only costs a duplicate compile, so this is a bound on the sharing and not on the run.

      hc_thread_mutex_unlock (backend_ctx->mux_kernel_build);

      return true;
    }

    char *cached_file_copy = hcstrdup (cached_file);

    if (cached_file_copy == NULL)
    {
      // same as a full table, the build goes ahead without sharing.

      hc_thread_mutex_unlock (backend_ctx->mux_kernel_build);

      return true;
    }

    build = &backend_ctx->kernel_builds[backend_ctx->kernel_builds_cnt];

    backend_ctx->kernel_builds_cnt++;

    build->cached_file = cached_file_copy;

    build->done   = false;
    build->failed = false;

    hc_thread_mutex_unlock (backend_ctx->mux_kernel_build);

    return true;
  }

  while (build->done == false)
  {
    hc_thread_cond_wait (backend_ctx->cond_kernel_build, backend_ctx->mux_kernel_build);
  }

  *out_failed = build->failed;

  hc_thread_mutex_unlock (backend_ctx->mux_kernel_build);

  return false;
}

static void kernel_build_finish (hashcat_ctx_t *hashcat_ctx, const char *cached_file, const bool ok)
{
  backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  if (backend_ctx->kernel_builds == NULL) return;

  hc_thread_mutex_lock (backend_ctx->mux_kernel_build);

  kernel_build_t *build = kernel_build_find (backend_ctx, cached_file);

  if (build != NULL)
  {
    build->done   = true;
    build->failed = (ok == false);
  }

  hc_thread_cond_broadcast (backend_ctx->cond_kernel_build);

  hc_thread_mutex_unlock (backend_ctx->mux_kernel_build);
}

#if defined (_WIN)

// nvrtc on Windows does not read the -I path as UTF-8, even though hashcat's manifest makes the process
// code page UTF-8, so a non-ASCII install directory breaks every include (#4885). The inc_* files are
// handed over in memory instead. A kernel includes them as M2S(INCLUDE_PATH/inc_x) and the headers
// include each other as plain "inc_x", so each file is registered under both names, sharing one buffer
// just as both spellings used to resolve to the same file on disk.

static int nvrtc_load_headers (hashcat_ctx_t *hashcat_ctx, const char *kernel_dir, char ***out_headers, char ***out_names)
{
  char **files = scan_directory (kernel_dir);

  if (files == NULL)
  {
    event_log_error (hashcat_ctx, "%s: %s", kernel_dir, strerror (errno));

    return -1;
  }

  int num_files = 0;

  for (int i = 0; files[i] != NULL; i++) num_files++;

  char **headers = (char **) hccalloc (num_files * 2, sizeof (char *));
  char **names   = (char **) hccalloc (num_files * 2, sizeof (char *));

  int idx = 0;

  for (int i = 0; files[i] != NULL; i++)
  {
    const char *name = filename_from_filepath (files[i]);

    if (strncmp (name, "inc_", 4) != 0) continue;

    size_t kernel_length = 0;
    char  *kernel_source = NULL;

    if (read_kernel_binary (hashcat_ctx, files[i], &kernel_length, &kernel_source) == false) continue;

    headers[idx] = kernel_source;
    hc_asprintf (&names[idx], "OpenCL/%s", name);
    idx++;

    headers[idx] = kernel_source;
    names[idx]   = hcstrdup (name);
    idx++;
  }

  for (int i = 0; files[i] != NULL; i++) hcfree (files[i]);

  hcfree (files);

  *out_headers = headers;
  *out_names   = names;

  return idx;
}

static void nvrtc_free_headers (char **headers, char **names, const int num_headers)
{
  for (int i = 0; i < num_headers; i++) hcfree (names[i]);

  // the two names of a file share one buffer, so free the even index only

  for (int i = 0; i < num_headers; i += 2) hcfree (headers[i]);

  hcfree (headers);

  hcfree (names);
}

#endif

// The separate clCompileProgram and clLinkProgram flow fails on Apple Silicon GPUs, so they build in
// one step instead. The device name is the only thing that identifies such a device, and it does not
// always begin with the GPU's name: clvk on a virtio-gpu device reports the GPU as
// "Virtio-GPU Venus (Apple M3 Pro)" (#4959).

static bool is_apple_silicon_device_name (const char *device_name)
{
  if (strncmp (device_name, "Apple M", 7) == 0) return true;

  if (strstr (device_name, "(Apple M") != NULL) return true;

  return false;
}

// NVRTC builds a main kernel as a cubin for the device's sm, rather than as PTX for the driver to
// compile, where the module asks for it with -D HC_NVRTC_NATIVE_CUBIN and NVRTC can build one, see
// scrypt_module_jit_build_options (). The register limit is applied when the driver compiles PTX,
// which a cubin skips, so a mode with one stays on PTX. The cache key and the build both ask here.

static bool nvrtc_native_cubin (hashcat_ctx_t *hashcat_ctx, const hc_device_param_t *device_param, const char *build_options_buf)
{
  const hashconfig_t *hashconfig = hashcat_ctx->hashconfig;

  if (device_param->is_cuda == false) return false;

  if (strstr (build_options_buf, "-D HC_NVRTC_NATIVE_CUBIN") == NULL) return false;

  if ((hashconfig->opti_type & OPTI_TYPE_REGISTER_LIMIT) != 0) return false;

  const int cuda_arch = (device_param->sm_major * 10) + device_param->sm_minor;

  const bool supported = hc_nvrtc_supports_cubin (hashcat_ctx, cuda_arch);

  return supported;
}

// Build one program, or load the build a previous run left in the cache. Which of the four runtimes
// is compiling is the only thing that changes: the cache lookup, the source read and the binary
// write are the same work whichever it is.
//
// The program the result lands in is named by its slot rather than by four out pointers, so a caller
// names the program to build and no more.

static bool load_kernel_program (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const char *kernel_name, char *source_file, char *cached_file, const char *build_options_buf, const bool cache_disable, const bool cache_refused, const hc_dev_program_t program, size_t *kernel_lengths, char **kernel_sources)
{
  const backend_ctx_t   *backend_ctx   = hashcat_ctx->backend_ctx;
  const hashconfig_t    *hashconfig    = hashcat_ctx->hashconfig;
  const user_options_t  *user_options  = hashcat_ctx->user_options;
  const folder_config_t *folder_config = hashcat_ctx->folder_config;

  const bool cached = (cache_refused == true) ? false : kernel_is_cached (cached_file, cache_disable);

  /**
   * kernel compile or load
   */

  // The Metal cache file holds the compiled pipelines and not, on every macOS, the library: the
  // library is built from the source on every run, and hc_mtlArchiveOpen picks the pipelines up.

  if ((cached == false) || (device_param->is_metal == true))
  {
    // Building is the slow half of a cold start and it is cached, so it is worth telling apart
    // from loading that cache. --task-time-breakdown is what reads these.

    EVENT (EVENT_KERNEL_BUILD_PRE);

    #if defined (DEBUG)
    if ((cached == false) && (user_options->quiet == false)) event_log_warning (hashcat_ctx, "* Device #%u: Kernel %s not found in cache. Please be patient...", device_param->device_id + 1, filename_from_filepath (cached_file));
    #endif

    if (read_kernel_binary (hashcat_ctx, source_file, kernel_lengths, kernel_sources) == false) return false;

    if (device_param->is_cuda == true)
    {
      const bool native_cubin = nvrtc_native_cubin (hashcat_ctx, device_param, build_options_buf);

      nvrtcProgram nvrtc_program;

      // DEBUG builds hand nvrtc the real .cl source filename instead of the generic per-category
      // literal ("main_kernel", "shared_kernel", ...), so a tool that reads nvrtc's embedded line
      // info (NVIDIA Compute Sanitizer) resolves a finding to "m17010-pure.cl:527" rather than
      // "main_kernel:527". #4920 gave this function two nvrtcCreateProgram call sites, so the name is
      // chosen once here and used by both.

      #if defined (DEBUG)
      const char *nvrtc_program_name = filename_from_filepath (source_file);
      #else
      const char *nvrtc_program_name = kernel_name;
      #endif

      #if defined (_WIN)
      // nvrtc copies the headers at create time, so they are freed right after (#4885)

      char **nvrtc_headers      = NULL;
      char **nvrtc_header_names = NULL;

      char *nvrtc_kernel_dir = NULL;

      hc_asprintf (&nvrtc_kernel_dir, "%s/OpenCL", folder_config->shared_dir);

      const int nvrtc_num_headers = nvrtc_load_headers (hashcat_ctx, nvrtc_kernel_dir, &nvrtc_headers, &nvrtc_header_names);

      hcfree (nvrtc_kernel_dir);

      if (nvrtc_num_headers == -1) return false;

      const int rc_nvrtcCreateProgram = hc_nvrtcCreateProgram (hashcat_ctx, &nvrtc_program, kernel_sources[0], nvrtc_program_name, nvrtc_num_headers, (const char * const *) nvrtc_headers, (const char * const *) nvrtc_header_names);

      nvrtc_free_headers (nvrtc_headers, nvrtc_header_names, nvrtc_num_headers);

      if (rc_nvrtcCreateProgram == -1) return false;
      #else
      if (hc_nvrtcCreateProgram (hashcat_ctx, &nvrtc_program, kernel_sources[0], nvrtc_program_name, 0, NULL, NULL) == -1) return false;
      #endif

      char **nvrtc_options = (char **) hccalloc (16 + strlen (build_options_buf) + 1, sizeof (char *)); // ...

      int nvrtc_options_idx = 0;

      if (backend_ctx->nvrtc_driver_version >= 12000)
      {
        nvrtc_options[nvrtc_options_idx++] = hcstrdup ("--std=c++14");
      }

      // DEBUG builds keep optimized kernels but add line info, so a tool like Compute Sanitizer can
      // resolve its backtrace to source:line. Deliberately not -G (full device debug), which turns
      // kernel optimization off entirely.

      #if defined (DEBUG)
      nvrtc_options[nvrtc_options_idx++] = hcstrdup ("--generate-line-info");
      #endif

      //nvrtc_options[nvrtc_options_idx++] = hcstrdup ("--restrict");
      nvrtc_options[nvrtc_options_idx++] = hcstrdup ("--gpu-architecture");

      hc_asprintf (&nvrtc_options[nvrtc_options_idx++], "%s_%d", (native_cubin == true) ? "sm" : "compute", (device_param->sm_major * 10) + device_param->sm_minor);

      if (backend_ctx->nvrtc_driver_version >= 12010)
      {
        nvrtc_options[nvrtc_options_idx++] = hcstrdup ("--split-compile");

        hc_asprintf (&nvrtc_options[nvrtc_options_idx++], "%d", 0);
      }

      if (backend_ctx->nvrtc_driver_version >= 12040)
      {
        nvrtc_options[nvrtc_options_idx++] = hcstrdup ("--minimal");
      }

      #if defined (_WIN)
      // cpath_real on _WIN uses forward slashes, but UNC paths (\\server\share)
      // become //server/share after conversion. The leading // is interpreted as a
      // C++ line comment when embedded in a -D preprocessor value, leaving
      // INCLUDE_PATH empty. The headers are handed over in memory instead (#4885),
      // so INCLUDE_PATH stays the relative subdirectory name they are registered under.
      hc_asprintf (&nvrtc_options[nvrtc_options_idx++], "-D INCLUDE_PATH=%s", "OpenCL");
      #elif defined (__CYGWIN__) || defined (__MSYS__)
      hc_asprintf (&nvrtc_options[nvrtc_options_idx++], "-D INCLUDE_PATH=%s", "OpenCL");
      #else
      hc_asprintf (&nvrtc_options[nvrtc_options_idx++], "-D INCLUDE_PATH=%s", folder_config->cpath_real);
      #endif

      hc_asprintf (&nvrtc_options[nvrtc_options_idx++], "-D XM2S(x)=#x");
      hc_asprintf (&nvrtc_options[nvrtc_options_idx++], "-D M2S(x)=XM2S(x)");
      hc_asprintf (&nvrtc_options[nvrtc_options_idx++], "-D MAX_THREADS_PER_BLOCK=%d", (user_options->kernel_threads_chgd == true) ? user_options->kernel_threads : device_param->kernel_threads_max);

      char *nvrtc_options_string = hcstrdup (build_options_buf);

      const int num_options = nvrtc_options_idx + nvrtc_make_options_array_from_string (nvrtc_options_string, nvrtc_options + nvrtc_options_idx);

      const int rc_nvrtcCompileProgram = hc_nvrtcCompileProgram (hashcat_ctx, nvrtc_program, num_options, (const char * const *) nvrtc_options);

      // Everything up to nvrtc_options_idx was built here. What nvrtc_make_options_array_from_string ()
      // appended past it points into nvrtc_options_string, which is freed as one piece just below.

      for (int i = 0; i < nvrtc_options_idx; i++) hcfree (nvrtc_options[i]);

      hcfree (nvrtc_options_string);
      hcfree (nvrtc_options);

      size_t build_log_size = 0;

      hc_nvrtcGetProgramLogSize (hashcat_ctx, nvrtc_program, &build_log_size);

      #if defined (DEBUG)
      if ((build_log_size > 1) || (rc_nvrtcCompileProgram == -1))
      #else
      if (rc_nvrtcCompileProgram == -1)
      #endif
      {
        char *build_log = (char *) hcmalloc (build_log_size + 1);

        if (hc_nvrtcGetProgramLog (hashcat_ctx, nvrtc_program, build_log) == -1)
        {
          hcfree (build_log);

          return false;
        }

        build_log[build_log_size] = 0;

        puts (build_log);

        hcfree (build_log);
      }

      if (rc_nvrtcCompileProgram == -1)
      {
        event_log_error (hashcat_ctx, "* Device #%u: Kernel %s build failed.", device_param->device_id + 1, source_file);

        return false;
      }

      size_t binary_size = 0;

      const int rc_binary_size = (native_cubin == true) ? hc_nvrtcGetCUBINSize (hashcat_ctx, nvrtc_program, &binary_size) : hc_nvrtcGetPTXSize (hashcat_ctx, nvrtc_program, &binary_size);

      if (rc_binary_size == -1) return false;

      char *binary = (char *) hcmalloc (binary_size);

      const int rc_binary = (native_cubin == true) ? hc_nvrtcGetCUBIN (hashcat_ctx, nvrtc_program, binary) : hc_nvrtcGetPTX (hashcat_ctx, nvrtc_program, binary);

      if (rc_binary == -1) return false;

      if (hc_nvrtcDestroyProgram (hashcat_ctx, &nvrtc_program) == -1) return false;

      #define LOG_SIZE 8192

      char *mod_info_log  = (char *) hcmalloc (LOG_SIZE + 1);
      char *mod_error_log = (char *) hcmalloc (LOG_SIZE + 1);

      int mod_cnt = 6;

      CUjit_option mod_opts[7];
      void *mod_vals[7];

      mod_opts[0] = CU_JIT_TARGET_FROM_CUCONTEXT;
      mod_vals[0] = (void *) 0;

      mod_opts[1] = CU_JIT_LOG_VERBOSE;
      mod_vals[1] = (void *) 1;

      mod_opts[2] = CU_JIT_INFO_LOG_BUFFER;
      mod_vals[2] = (void *) mod_info_log;

      mod_opts[3] = CU_JIT_INFO_LOG_BUFFER_SIZE_BYTES;
      mod_vals[3] = (void *) LOG_SIZE;

      mod_opts[4] = CU_JIT_ERROR_LOG_BUFFER;
      mod_vals[4] = (void *) mod_error_log;

      mod_opts[5] = CU_JIT_ERROR_LOG_BUFFER_SIZE_BYTES;
      mod_vals[5] = (void *) LOG_SIZE;

      if (hashconfig->opti_type & OPTI_TYPE_REGISTER_LIMIT)
      {
        mod_opts[6] = CU_JIT_MAX_REGISTERS;
        mod_vals[6] = (void *) 128;

        mod_cnt++;
      }

      #if defined (WITH_CUBIN)

      char *jit_info_log  = (char *) hcmalloc (LOG_SIZE + 1);
      char *jit_error_log = (char *) hcmalloc (LOG_SIZE + 1);

      int jit_cnt = 6;

      CUjit_option jit_opts[7];
      void *jit_vals[7];

      jit_opts[0] = CU_JIT_TARGET_FROM_CUCONTEXT;
      jit_vals[0] = (void *) 0;

      jit_opts[1] = CU_JIT_LOG_VERBOSE;
      jit_vals[1] = (void *) 1;

      jit_opts[2] = CU_JIT_INFO_LOG_BUFFER;
      jit_vals[2] = (void *) jit_info_log;

      jit_opts[3] = CU_JIT_INFO_LOG_BUFFER_SIZE_BYTES;
      jit_vals[3] = (void *) LOG_SIZE;

      jit_opts[4] = CU_JIT_ERROR_LOG_BUFFER;
      jit_vals[4] = (void *) jit_error_log;

      jit_opts[5] = CU_JIT_ERROR_LOG_BUFFER_SIZE_BYTES;
      jit_vals[5] = (void *) LOG_SIZE;

      if (hashconfig->opti_type & OPTI_TYPE_REGISTER_LIMIT)
      {
        jit_opts[6] = CU_JIT_MAX_REGISTERS;
        jit_vals[6] = (void *) 128;

        jit_cnt++;
      }

      CUlinkState state = NULL;

      void *cubin = binary;

      size_t cubin_size = binary_size;

      if (native_cubin == false)
      {
        if (hc_cuLinkCreate (hashcat_ctx, jit_cnt, jit_opts, jit_vals, &state) == -1)
        {
          event_log_error (hashcat_ctx, "* Device #%u: Kernel %s link failed. Error Log:", device_param->device_id + 1, source_file);
          event_log_error (hashcat_ctx, "%s", jit_error_log);
          event_log_error (hashcat_ctx, NULL);

          return false;
        }

        if (hc_cuLinkAddData (hashcat_ctx, state, CU_JIT_INPUT_PTX, binary, binary_size, kernel_name, 0, NULL, NULL) == -1)
        {
          event_log_error (hashcat_ctx, "* Device #%u: Kernel %s link failed. Error Log:", device_param->device_id + 1, source_file);
          event_log_error (hashcat_ctx, "%s", jit_error_log);
          event_log_error (hashcat_ctx, NULL);

          return false;
        }

        if (hc_cuLinkComplete (hashcat_ctx, state, &cubin, &cubin_size) == -1)
        {
          event_log_error (hashcat_ctx, "* Device #%u: Kernel %s link failed. Error Log:", device_param->device_id + 1, source_file);
          event_log_error (hashcat_ctx, "%s", jit_error_log);
          event_log_error (hashcat_ctx, NULL);

          return false;
        }

        #if defined (DEBUG)
        event_log_info (hashcat_ctx, "* Device #%u: Kernel %s link successful. Info Log:", device_param->device_id + 1, source_file);
        event_log_info (hashcat_ctx, "%s", jit_info_log);
        event_log_info (hashcat_ctx, NULL);
        #endif
      }

      if (hc_cuModuleLoadDataEx (hashcat_ctx, &device_param->cuda_module[program], cubin, mod_cnt, mod_opts, mod_vals) == -1)
      {
        event_log_error (hashcat_ctx, "* Device #%u: Kernel %s load failed. Error Log:", device_param->device_id + 1, source_file);
        event_log_error (hashcat_ctx, "%s", mod_error_log);
        event_log_error (hashcat_ctx, NULL);

        return false;
      }

      #if defined (DEBUG)
      event_log_info (hashcat_ctx, "* Device #%u: Kernel %s load successful. Info Log:", device_param->device_id + 1, source_file);
      event_log_info (hashcat_ctx, "%s", mod_info_log);
      event_log_info (hashcat_ctx, NULL);
      #endif

      if (cache_disable == false)
      {
        if (write_kernel_binary (hashcat_ctx, cached_file, cubin, cubin_size) == false) return false;
      }

      if ((state != NULL) && (hc_cuLinkDestroy (hashcat_ctx, state) == -1)) return false;

      hcfree (jit_info_log);
      hcfree (jit_error_log);

      #else

      if (hc_cuModuleLoadDataEx (hashcat_ctx, &device_param->cuda_module[program], binary, mod_cnt, mod_opts, mod_vals) == -1)
      {
        event_log_error (hashcat_ctx, "* Device #%u: Kernel %s load failed. Error Log:", device_param->device_id + 1, source_file);
        event_log_error (hashcat_ctx, "%s", mod_error_log);
        event_log_error (hashcat_ctx, NULL);

        return false;
      }

      #if defined (DEBUG)
      event_log_info (hashcat_ctx, "* Device #%u: Kernel %s load successful. Info Log:", device_param->device_id + 1, source_file);
      event_log_info (hashcat_ctx, "%s", mod_info_log);
      event_log_info (hashcat_ctx, NULL);
      #endif

      if (cache_disable == false)
      {
        if (write_kernel_binary (hashcat_ctx, cached_file, binary, binary_size) == false) return false;
      }

      #endif

      hcfree (mod_info_log);
      hcfree (mod_error_log);

      hcfree (binary);
    }

    if (device_param->is_hip == true)
    {
      hiprtcProgram hiprtc_program;

      if (hc_hiprtcCreateProgram (hashcat_ctx, &hiprtc_program, kernel_sources[0], kernel_name, 0, NULL, NULL) == -1) return false;

      char **hiprtc_options = (char **) hccalloc (16 + strlen (build_options_buf) + 1, sizeof (char *)); // ...

      int hiprtc_options_idx = 0;

      hc_asprintf (&hiprtc_options[hiprtc_options_idx++], "-D MAX_THREADS_PER_BLOCK=%d", (user_options->kernel_threads_chgd == true) ? user_options->kernel_threads : device_param->kernel_threads_max);
      hc_asprintf (&hiprtc_options[hiprtc_options_idx++], "--gpu-architecture=%s", device_param->gcnArchName);

      if ((hashconfig->opts_type & OPTS_TYPE_THREAD_MULTI_DISABLE) == 0)
      {
        hc_asprintf (&hiprtc_options[hiprtc_options_idx++], "--gpu-max-threads-per-block=%d", (user_options->kernel_threads_chgd == true) ? user_options->kernel_threads : device_param->kernel_threads_max);
      }

      #if defined (_WIN)
      // See NVRTC comment above: avoid embedding cpath_real in -D INCLUDE_PATH
      // because UNC paths become // after forward-slash conversion and are then
      // treated as C++ comments by the compiler preprocessor.
      hc_asprintf (&hiprtc_options[hiprtc_options_idx++], "-I%s", folder_config->shared_dir);
      hc_asprintf (&hiprtc_options[hiprtc_options_idx++], "-D INCLUDE_PATH=%s", "OpenCL");
      #elif defined (__CYGWIN__) || defined (__MSYS__)
      hc_asprintf (&hiprtc_options[hiprtc_options_idx++], "-D INCLUDE_PATH=%s/OpenCL/", folder_config->cwd);
      // ugly, but required since HIPRTC is changing the current working folder to the temporary compile folder
      #else
      hc_asprintf (&hiprtc_options[hiprtc_options_idx++], "-D INCLUDE_PATH=%s", folder_config->cpath_real);
      #endif

      hc_asprintf (&hiprtc_options[hiprtc_options_idx++], "-D XM2S(x)=#x");
      hc_asprintf (&hiprtc_options[hiprtc_options_idx++], "-D M2S(x)=XM2S(x)");

      // hiprtc compiles in a GNU mode by default, where linux and unix are predefined macros, and
      // INCLUDE_PATH goes through M2S (): an install path holding either word reached the compiler
      // rewritten. In ISO C++17 neither is defined.

      hc_asprintf (&hiprtc_options[hiprtc_options_idx++], "-std=c++17");

      // A long branch in a called function can be relaxed through s[30:31], the return address,
      // which nothing saves, so the function returns into the branch target and the wave never
      // finishes. Without the pre-allocation reservation the register scavenger picks a pair that
      // is dead at the branch.
      // https://github.com/llvm/llvm-project/issues/224205
      //
      // The option dates from LLVM 17, and HIP 6.2, the oldest hashcat accepts, ships LLVM 18. DTK
      // reports HIP 6.3 but keeps the legacy 792-byte hipDeviceProp_t, so its version says nothing
      // about its LLVM, and LLVM ends the process on an option it does not know.

      const HIPRTC_PTR *hiprtc = backend_ctx->hiprtc;

      if (hiprtc->is_dtk == false)
      {
        hc_asprintf (&hiprtc_options[hiprtc_options_idx++], "-mllvm");
        hc_asprintf (&hiprtc_options[hiprtc_options_idx++], "-amdgpu-long-branch-factor=0");
      }

      char *hiprtc_options_string = hcstrdup (build_options_buf);

      const int num_options = hiprtc_options_idx + hiprtc_make_options_array_from_string (hiprtc_options_string, hiprtc_options + hiprtc_options_idx);

      const int rc_hiprtcCompileProgram = hc_hiprtcCompileProgram (hashcat_ctx, hiprtc_program, num_options, (const char * const *) hiprtc_options);

      // Same split as the nvrtc path above: this range was built here, what follows it points into
      // hiprtc_options_string.

      for (int i = 0; i < hiprtc_options_idx; i++) hcfree (hiprtc_options[i]);

      hcfree (hiprtc_options_string);
      hcfree (hiprtc_options);

      size_t build_log_size = 0;

      hc_hiprtcGetProgramLogSize (hashcat_ctx, hiprtc_program, &build_log_size);

      #if defined (DEBUG)
      if ((build_log_size > 1) || (rc_hiprtcCompileProgram == -1))
      #else
      if (rc_hiprtcCompileProgram == -1)
      #endif
      {
        char *build_log = (char *) hcmalloc (build_log_size + 1);

        if (hc_hiprtcGetProgramLog (hashcat_ctx, hiprtc_program, build_log) == -1)
        {
          hcfree (build_log);

          return false;
        }

        build_log[build_log_size] = 0;

        puts (build_log);

        hcfree (build_log);
      }

      if (rc_hiprtcCompileProgram == -1)
      {
        event_log_error (hashcat_ctx, "* Device #%u: Kernel %s build failed.", device_param->device_id + 1, source_file);

        return false;
      }

      size_t binary_size = 0;

      if (hc_hiprtcGetCodeSize (hashcat_ctx, hiprtc_program, &binary_size) == -1) return false;

      char *binary = (char *) hcmalloc (binary_size);

      if (hc_hiprtcGetCode (hashcat_ctx, hiprtc_program, binary) == -1) return false;

      if (hc_hiprtcDestroyProgram (hashcat_ctx, &hiprtc_program) == -1) return false;

      #define LOG_SIZE 8192

      char *mod_info_log  = (char *) hcmalloc (LOG_SIZE + 1);
      char *mod_error_log = (char *) hcmalloc (LOG_SIZE + 1);

      int mod_cnt = 6;

      hipJitOption mod_opts[6];
      void *mod_vals[6];

      mod_opts[0] = hipJitOptionTargetFromContext;
      mod_vals[0] = (void *) 0;

      mod_opts[1] = hipJitOptionLogVerbose;
      mod_vals[1] = (void *) 1;

      mod_opts[2] = hipJitOptionInfoLogBuffer;
      mod_vals[2] = (void *) mod_info_log;

      mod_opts[3] = hipJitOptionInfoLogBufferSizeBytes;
      mod_vals[3] = (void *) LOG_SIZE;

      mod_opts[4] = hipJitOptionErrorLogBuffer;
      mod_vals[4] = (void *) mod_error_log;

      mod_opts[5] = hipJitOptionErrorLogBufferSizeBytes;
      mod_vals[5] = (void *) LOG_SIZE;

      if (hc_hipModuleLoadDataEx (hashcat_ctx, &device_param->hip_module[program], binary, mod_cnt, mod_opts, mod_vals) == -1)
      {
        event_log_error (hashcat_ctx, "* Device #%u: Kernel %s load failed. Error Log:", device_param->device_id + 1, source_file);
        event_log_error (hashcat_ctx, "%s", mod_error_log);
        event_log_error (hashcat_ctx, NULL);

        return false;
      }

      #if defined (DEBUG)
      event_log_info (hashcat_ctx, "* Device #%u: Kernel %s load successful. Info Log:", device_param->device_id + 1, source_file);
      event_log_info (hashcat_ctx, "%s", mod_info_log);
      event_log_info (hashcat_ctx, NULL);
      #endif

      if (cache_disable == false)
      {
        if (write_kernel_binary (hashcat_ctx, cached_file, binary, binary_size) == false) return false;
      }

      hcfree (mod_info_log);
      hcfree (mod_error_log);

      hcfree (binary);
    }

    #if defined (__APPLE__)
    if (device_param->is_metal == true)
    {
      mtl_library metal_lib = NULL;

      // A program is built at the size level when its module asks for it with -D METAL_OPT_SIZE,
      // for kernels that run faster there. The source and the options stay with the program for
      // the kernels the default level cannot build, see hc_mtlCreateKernel.

      const bool opt_size = (build_options_buf != NULL) && (strstr (build_options_buf, "-D METAL_OPT_SIZE") != NULL);

      if (hc_mtlCreateLibraryWithSource (hashcat_ctx, device_param, device_param->metal_device, kernel_sources[0], build_options_buf, folder_config->cpath_real, &metal_lib, opt_size) == -1) return false;

      device_param->metal_library[program] = metal_lib;

      device_param->metal_program_opt_size[program] = opt_size;

      hc_mtlReleaseLibrary (hashcat_ctx, &device_param->metal_library_size[program]);

      hcfree (device_param->metal_program_source[program]);
      hcfree (device_param->metal_program_options[program]);
      hcfree (device_param->metal_program_size_kernels[program]);

      device_param->metal_program_source[program]       = hcstrdup (kernel_sources[0]);
      device_param->metal_program_options[program]      = (build_options_buf != NULL) ? hcstrdup (build_options_buf) : NULL;
      device_param->metal_program_size_kernels[program] = hc_mtlOptSizeKernels (cached_file, cache_disable);

      if (hc_mtlArchiveOpen (hashcat_ctx, device_param, program, cached_file, cache_disable) == -1) return false;

      #if defined (DEBUG)
      event_log_info (hashcat_ctx, "* Device #%u: Kernel %s load successful.", device_param->device_id + 1, source_file);
      event_log_info (hashcat_ctx, NULL);
      #endif
    }
    #endif // __APPLE__

    if (device_param->is_opencl == true)
    {
      size_t build_log_size = 0;

      int CL_rc;

      cl_program p1 = NULL;

      // Apple's OpenCL drivers abort in a split compile and link, so its devices build in one step

      if ((is_apple_silicon_device_name (device_param->device_name) == true) || (device_param->opencl_platform_vendor_id == VENDOR_ID_APPLE))
      {
        if (hc_clCreateProgramWithSource (hashcat_ctx, device_param->opencl_context, 1, (const char **) kernel_sources, NULL, &device_param->opencl_program[program]) == -1) return false;

        CL_rc = hc_clBuildProgram (hashcat_ctx, device_param->opencl_program[program], 1, &device_param->opencl_device, build_options_buf, NULL, NULL);

        hc_clGetProgramBuildInfo (hashcat_ctx, device_param->opencl_program[program], device_param->opencl_device, CL_PROGRAM_BUILD_LOG, 0, NULL, &build_log_size);
      }
      else
      {
        if (hc_clCreateProgramWithSource (hashcat_ctx, device_param->opencl_context, 1, (const char **) kernel_sources, NULL, &p1) == -1) return false;

        CL_rc = hc_clCompileProgram (hashcat_ctx, p1, 1, &device_param->opencl_device, build_options_buf, 0, NULL, NULL, NULL, NULL);

        hc_clGetProgramBuildInfo (hashcat_ctx, p1, device_param->opencl_device, CL_PROGRAM_BUILD_LOG, 0, NULL, &build_log_size);
      }

      #if defined (DEBUG)
      if ((build_log_size > 1) || (CL_rc == -1))
      #else
      if (CL_rc == -1)
      #endif
      {
        char *build_log = (char *) hcmalloc (build_log_size + 1);

        int rc_clGetProgramBuildInfo;

        if ((is_apple_silicon_device_name (device_param->device_name) == true) || (device_param->opencl_platform_vendor_id == VENDOR_ID_APPLE))
        {
          rc_clGetProgramBuildInfo = hc_clGetProgramBuildInfo (hashcat_ctx, device_param->opencl_program[program], device_param->opencl_device, CL_PROGRAM_BUILD_LOG, build_log_size, build_log, NULL);
        }
        else
        {
          rc_clGetProgramBuildInfo = hc_clGetProgramBuildInfo (hashcat_ctx, p1, device_param->opencl_device, CL_PROGRAM_BUILD_LOG, build_log_size, build_log, NULL);
        }

        if (rc_clGetProgramBuildInfo == -1)
        {
          hcfree (build_log);

          hc_clReleaseProgramPtr (hashcat_ctx, &p1);

          return false;
        }

        build_log[build_log_size] = 0;

        puts (build_log);

        hcfree (build_log);
      }

      if (CL_rc == -1)
      {
        hc_clReleaseProgramPtr (hashcat_ctx, &p1);

        return false;
      }

      if ((is_apple_silicon_device_name (device_param->device_name) == false) && (device_param->opencl_platform_vendor_id != VENDOR_ID_APPLE))
      {
        cl_program t2[1];

        t2[0] = p1;

        cl_program fin;

        if (hc_clLinkProgram (hashcat_ctx, device_param->opencl_context, 1, &device_param->opencl_device, NULL, 1, t2, NULL, NULL, &fin) == -1)
        {
          hc_clReleaseProgramPtr (hashcat_ctx, &p1);

          return false;
        }

        // it seems errors caused by clLinkProgram() do not go into CL_PROGRAM_BUILD
        // I couldn't find any information on the web explaining how else to retrieve the error messages from the linker

        device_param->opencl_program[program] = fin;

        hc_clReleaseProgramPtr (hashcat_ctx, &p1);
      }

      if (cache_disable == false)
      {
        size_t binary_size;

        if (hc_clGetProgramInfo (hashcat_ctx, device_param->opencl_program[program], CL_PROGRAM_BINARY_SIZES, sizeof (size_t), &binary_size, NULL) == -1) return false;

        char *binary = (char *) hcmalloc (binary_size);

        if (hc_clGetProgramInfo (hashcat_ctx, device_param->opencl_program[program], CL_PROGRAM_BINARIES, sizeof (char *), &binary, NULL) == -1) return false;

        if (write_kernel_binary (hashcat_ctx, cached_file, binary, binary_size) == false) return false;

        hcfree (binary);
      }
    }
    EVENT (EVENT_KERNEL_BUILD_POST);

  }
  else
  {
    if (read_kernel_binary (hashcat_ctx, cached_file, kernel_lengths, kernel_sources) == false) return false;

    if (device_param->is_cuda == true)
    {
      #define LOG_SIZE 8192

      char *mod_info_log  = (char *) hcmalloc (LOG_SIZE + 1);
      char *mod_error_log = (char *) hcmalloc (LOG_SIZE + 1);

      int mod_cnt = 6;

      CUjit_option mod_opts[7];
      void *mod_vals[7];

      mod_opts[0] = CU_JIT_TARGET_FROM_CUCONTEXT;
      mod_vals[0] = (void *) 0;

      mod_opts[1] = CU_JIT_LOG_VERBOSE;
      mod_vals[1] = (void *) 1;

      mod_opts[2] = CU_JIT_INFO_LOG_BUFFER;
      mod_vals[2] = (void *) mod_info_log;

      mod_opts[3] = CU_JIT_INFO_LOG_BUFFER_SIZE_BYTES;
      mod_vals[3] = (void *) LOG_SIZE;

      mod_opts[4] = CU_JIT_ERROR_LOG_BUFFER;
      mod_vals[4] = (void *) mod_error_log;

      mod_opts[5] = CU_JIT_ERROR_LOG_BUFFER_SIZE_BYTES;
      mod_vals[5] = (void *) LOG_SIZE;

      if (hashconfig->opti_type & OPTI_TYPE_REGISTER_LIMIT)
      {
        mod_opts[6] = CU_JIT_MAX_REGISTERS;
        mod_vals[6] = (void *) 128;

        mod_cnt++;
      }

      if (hc_cuModuleLoadDataEx (hashcat_ctx, &device_param->cuda_module[program], kernel_sources[0], mod_cnt, mod_opts, mod_vals) == -1)
      {
        event_log_error (hashcat_ctx, "* Device #%u: Kernel %s load failed. Error Log:", device_param->device_id + 1, source_file);
        event_log_error (hashcat_ctx, "%s", mod_error_log);
        event_log_error (hashcat_ctx, NULL);

        hcfree (mod_info_log);
        hcfree (mod_error_log);

        return false;
      }

      #if defined (DEBUG)
      event_log_info (hashcat_ctx, "* Device #%u: Kernel %s load successful. Info Log:", device_param->device_id + 1, source_file);
      event_log_info (hashcat_ctx, "%s", mod_info_log);
      event_log_info (hashcat_ctx, NULL);
      #endif

      hcfree (mod_info_log);
      hcfree (mod_error_log);
    }

    if (device_param->is_hip == true)
    {
      #define LOG_SIZE 8192

      char *mod_info_log  = (char *) hcmalloc (LOG_SIZE + 1);
      char *mod_error_log = (char *) hcmalloc (LOG_SIZE + 1);

      int mod_cnt = 6;

      hipJitOption mod_opts[6];
      void *mod_vals[6];

      mod_opts[0] = hipJitOptionTargetFromContext;
      mod_vals[0] = (void *) 0;

      mod_opts[1] = hipJitOptionLogVerbose;
      mod_vals[1] = (void *) 1;

      mod_opts[2] = hipJitOptionInfoLogBuffer;
      mod_vals[2] = (void *) mod_info_log;

      mod_opts[3] = hipJitOptionInfoLogBufferSizeBytes;
      mod_vals[3] = (void *) LOG_SIZE;

      mod_opts[4] = hipJitOptionErrorLogBuffer;
      mod_vals[4] = (void *) mod_error_log;

      mod_opts[5] = hipJitOptionErrorLogBufferSizeBytes;
      mod_vals[5] = (void *) LOG_SIZE;

      if (hc_hipModuleLoadDataEx (hashcat_ctx, &device_param->hip_module[program], kernel_sources[0], mod_cnt, mod_opts, mod_vals) == -1)
      {
        event_log_error (hashcat_ctx, "* Device #%u: Kernel %s load failed. Error Log:", device_param->device_id + 1, source_file);
        event_log_error (hashcat_ctx, "%s", mod_error_log);
        event_log_error (hashcat_ctx, NULL);

        hcfree (mod_info_log);
        hcfree (mod_error_log);

        return false;
      }

      #if defined (DEBUG)
      event_log_info (hashcat_ctx, "* Device #%u: Kernel %s load successful. Info Log:", device_param->device_id + 1, source_file);
      event_log_info (hashcat_ctx, "%s", mod_info_log);
      event_log_info (hashcat_ctx, NULL);
      #endif

      hcfree (mod_info_log);
      hcfree (mod_error_log);
    }

    if (device_param->is_opencl == true)
    {
      if (hc_clCreateProgramWithBinary (hashcat_ctx, device_param->opencl_context, 1, &device_param->opencl_device, kernel_lengths, (const unsigned char **) kernel_sources, NULL, &device_param->opencl_program[program]) == -1) return false;

      if (hc_clBuildProgram (hashcat_ctx, device_param->opencl_program[program], 1, &device_param->opencl_device, build_options_buf, NULL, NULL) == -1) return false;
    }
  }

  return true;
}

// The source buffer is owned here rather than inside the function above. That function leaves by 36
// different returns once it holds the buffer, so it has no single exit to free it on.

static bool load_kernel_build (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const char *kernel_name, char *source_file, char *cached_file, const char *build_options_buf, const bool cache_disable, const hc_dev_program_t program)
{
  size_t kernel_lengths_buf = 0;

  size_t *kernel_lengths = &kernel_lengths_buf;

  char *kernel_sources_buf = NULL;

  char **kernel_sources = &kernel_sources_buf;

  // A cache key can match a binary the runtime no longer accepts, when an update changed the compiler
  // but nothing the key is made of. Giving up there would fail the device on every start until the
  // cache is deleted by hand, so the program is built from the source and the build overwrites the
  // file. Metal is left out: its cache holds pipelines, and its build already starts from the source.

  const bool from_cache = (device_param->is_metal == false) && (kernel_is_cached (cached_file, cache_disable) == true);

  bool rc = load_kernel_program (hashcat_ctx, device_param, kernel_name, source_file, cached_file, build_options_buf, cache_disable, false, program, kernel_lengths, kernel_sources);

  if ((rc == false) && (from_cache == true))
  {
    event_log_warning (hashcat_ctx, "* Device #%u: The runtime refused the cached kernel %s. Building it again.", device_param->device_id + 1, cached_file);
    event_log_warning (hashcat_ctx, NULL);

    if (device_param->is_opencl == true) hc_clReleaseProgramPtr (hashcat_ctx, &device_param->opencl_program[program]);

    hcfree (kernel_sources[0]);

    kernel_sources[0] = NULL;

    rc = load_kernel_program (hashcat_ctx, device_param, kernel_name, source_file, cached_file, build_options_buf, cache_disable, true, program, kernel_lengths, kernel_sources);
  }

  hcfree (kernel_sources[0]);

  return rc;
}

// The election sits here for the same reason the buffer sits one level up. A build leaves by many
// different returns and every one of them has to release whoever is waiting.

static bool load_kernel (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const char *kernel_name, char *source_file, char *cached_file, const char *build_options_buf, const bool cache_disable, const hc_dev_program_t program)
{
  // A cache hit writes nothing, so those devices cannot collide with each other and are not made to
  // queue behind one another.

  if (kernel_is_cached (cached_file, cache_disable) == true)
  {
    return load_kernel_build (hashcat_ctx, device_param, kernel_name, source_file, cached_file, build_options_buf, cache_disable, program);
  }

  bool builder_failed = false;

  const bool is_builder = kernel_build_claim (hashcat_ctx, cached_file, &builder_failed);

  if (is_builder == false)
  {
    // another device of this class built it while we waited. Its failure is ours too, because we
    // would be compiling the same source with the same options for the same device.

    if (builder_failed == true) return false;

    return load_kernel_build (hashcat_ctx, device_param, kernel_name, source_file, cached_file, build_options_buf, cache_disable, program);
  }

  const bool rc = load_kernel_build (hashcat_ctx, device_param, kernel_name, source_file, cached_file, build_options_buf, cache_disable, program);

  kernel_build_finish (hashcat_ctx, cached_file, rc);

  return rc;
}


// One kernel, created and measured. Every backend builds the same list of kernels in the same order
// under the same conditions, and differs only in the call that turns a name into a handle and in how
// the four figures behind that handle are obtained. That is all this function holds, so the list
// itself exists once, further down, rather than once per backend.
//
// A create that fails is not fatal. The device is dropped and the run carries on without it, which
// is what -2 means to the caller. A failed measurement is, because it means the handle is there and
// the runtime will not describe it.

static int backend_session_setup_kernel (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const hc_dev_kern_t slot, const hc_dev_program_t program, const char *kernel_name)
{
  if (device_param->is_cuda == true)
  {
    if (hc_cuModuleGetFunction (hashcat_ctx, &device_param->cuda_function[slot], device_param->cuda_module[program], kernel_name) == -1)
    {
      event_log_warning (hashcat_ctx, "* Device #%u: Kernel %s create failed.", device_param->device_id + 1, kernel_name);

      device_param->skipped_warning = true;

      return -2;
    }

    if (get_cuda_kernel_wgs (hashcat_ctx, device_param->cuda_function[slot], &device_param->kernel_wgs[slot]) == -1) return -1;

    if (get_cuda_kernel_local_mem_size (hashcat_ctx, device_param->cuda_function[slot], &device_param->kernel_local_mem_size[slot]) == -1) return -1;

    device_param->kernel_dynamic_local_mem_size[slot] = device_param->device_local_mem_size - device_param->kernel_local_mem_size[slot];

    device_param->kernel_preferred_wgs_multiple[slot] = device_param->cuda_warp_size;
  }

  if (device_param->is_hip == true)
  {
    if (hc_hipModuleGetFunction (hashcat_ctx, &device_param->hip_function[slot], device_param->hip_module[program], kernel_name) == -1)
    {
      event_log_warning (hashcat_ctx, "* Device #%u: Kernel %s create failed.", device_param->device_id + 1, kernel_name);

      device_param->skipped_warning = true;

      return -2;
    }

    if (get_hip_kernel_wgs (hashcat_ctx, device_param->hip_function[slot], &device_param->kernel_wgs[slot]) == -1) return -1;

    if (get_hip_kernel_local_mem_size (hashcat_ctx, device_param->hip_function[slot], &device_param->kernel_local_mem_size[slot]) == -1) return -1;

    device_param->kernel_dynamic_local_mem_size[slot] = device_param->device_local_mem_size - device_param->kernel_local_mem_size[slot];

    device_param->kernel_preferred_wgs_multiple[slot] = device_param->hip_warp_size;
  }

  #if defined (__APPLE__)
  if (device_param->is_metal == true)
  {
    if (hc_mtlCreateKernel (hashcat_ctx, device_param, device_param->metal_device, device_param->metal_library[program], program, slot, kernel_name, &device_param->metal_function[slot], &device_param->metal_pipeline[slot]) == -1)
    {
      event_log_warning (hashcat_ctx, "* Device #%u: Kernel %s create failed.", device_param->device_id + 1, kernel_name);

      device_param->skipped_warning = true;

      return -2;
    }

    if (get_metal_kernel_wgs (hashcat_ctx, device_param->metal_pipeline[slot], &device_param->kernel_wgs[slot]) == -1) return -1;

    if (get_metal_kernel_local_mem_size (hashcat_ctx, device_param->metal_pipeline[slot], &device_param->kernel_local_mem_size[slot]) == -1) return -1;

    if (get_metal_kernel_preferred_wgs_multiple (hashcat_ctx, device_param->metal_pipeline[slot], &device_param->kernel_preferred_wgs_multiple[slot]) == -1) return -1;

    // Metal has no equivalent of the dynamic threadgroup memory the other three report.

    device_param->kernel_dynamic_local_mem_size[slot] = 0;
  }
  #endif // __APPLE__

  if (device_param->is_opencl == true)
  {
    if (hc_clCreateKernel (hashcat_ctx, device_param->opencl_program[program], kernel_name, &device_param->opencl_kernel[slot]) == -1)
    {
      event_log_warning (hashcat_ctx, "* Device #%u: Kernel %s create failed.", device_param->device_id + 1, kernel_name);

      device_param->skipped_warning = true;

      return -2;
    }

    if (get_opencl_kernel_wgs (hashcat_ctx, device_param, device_param->opencl_kernel[slot], &device_param->kernel_wgs[slot]) == -1) return -1;

    if (get_opencl_kernel_local_mem_size (hashcat_ctx, device_param, device_param->opencl_kernel[slot], &device_param->kernel_local_mem_size[slot]) == -1) return -1;

    if (get_opencl_kernel_dynamic_local_mem_size (hashcat_ctx, device_param, device_param->opencl_kernel[slot], &device_param->kernel_dynamic_local_mem_size[slot]) == -1) return -1;

    if (get_opencl_kernel_preferred_wgs_multiple (hashcat_ctx, device_param, device_param->opencl_kernel[slot], &device_param->kernel_preferred_wgs_multiple[slot]) == -1) return -1;
  }

  return 0;
}

#define SETUP_KERNEL(slot, program, name)                                                                     \
  do {                                                                                                        \
    const int rc_setup = backend_session_setup_kernel (hashcat_ctx, device_param, (slot), (program), (name));  \
    if (rc_setup != 0) return rc_setup;                                                                       \
  } while (0)

// The kernels every run needs whatever the hash mode is. They come out of the shared program, which
// is built once and is the same for every mode.

static int backend_session_setup_kernel_shared (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param)
{
  SETUP_KERNEL (HC_DEV_KERN_MEMSET,        HC_DEV_PROGRAM_SHARED, "gpu_memset");
  SETUP_KERNEL (HC_DEV_KERN_BZERO,         HC_DEV_PROGRAM_SHARED, "gpu_bzero");
  SETUP_KERNEL (HC_DEV_KERN_ATINIT,        HC_DEV_PROGRAM_SHARED, "gpu_atinit");
  SETUP_KERNEL (HC_DEV_KERN_DECOMPRESS,    HC_DEV_PROGRAM_SHARED, "gpu_decompress");
  SETUP_KERNEL (HC_DEV_KERN_DECOMPRESS_FC, HC_DEV_PROGRAM_SHARED, "gpu_decompress_fc");
  SETUP_KERNEL (HC_DEV_KERN_DECOMPRESS_FC_CO, HC_DEV_PROGRAM_SHARED, "gpu_decompress_fc_co");
  SETUP_KERNEL (HC_DEV_KERN_UTF8TOUTF16LE, HC_DEV_PROGRAM_SHARED, "gpu_utf8_to_utf16");

  return 0;
}

// Every kernel a hash mode needs, in the order they are created. The list is the same on all four
// backends, and so are the conditions each kernel is created under, so it is written once here and
// backend_session_setup_kernel () above is where each slot turns into a runtime call.
//
// OpenCL is the one exception, and it is a real one rather than drift. It binds an argument to the
// kernel object, where the other three hand the arguments over at launch, so three kernels have
// their arguments set here and nowhere else.

static int backend_session_setup_kernel_types (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, int kern_type)
{
  const hashconfig_t   *hashconfig   = hashcat_ctx->hashconfig;
  const user_options_t *user_options = hashcat_ctx->user_options;

  if (device_param->is_opencl == true)
  {
    // GPU autotune init

    if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_ATINIT], 0, sizeof (cl_mem),   device_param->kernel_params_atinit[0]) == -1) return -1;
    if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_ATINIT], 1, sizeof (cl_ulong), device_param->kernel_params_atinit[1]) == -1) return -1;

    // GPU utf8 to utf16le init

    if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_UTF8TOUTF16LE], 0, sizeof (cl_mem),   device_param->kernel_params_utf8toutf16le[0]) == -1) return -1;
    if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_UTF8TOUTF16LE], 1, sizeof (cl_ulong), device_param->kernel_params_utf8toutf16le[1]) == -1) return -1;

    // GPU decompress

    if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_DECOMPRESS], 0, sizeof (cl_mem),   device_param->kernel_params_decompress[0]) == -1) return -1;
    if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_DECOMPRESS], 1, sizeof (cl_mem),   device_param->kernel_params_decompress[1]) == -1) return -1;
    if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_DECOMPRESS], 2, sizeof (cl_mem),   device_param->kernel_params_decompress[2]) == -1) return -1;
    if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_DECOMPRESS], 3, sizeof (cl_ulong), device_param->kernel_params_decompress[3]) == -1) return -1;

    // GPU decompress (hcwl front-coded container) - shares the same three buffers; the emit-window
    // scalars (args 3,4,5) are bound per launch in run_kernel_decompress_fc.

    if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_DECOMPRESS_FC], 0, sizeof (cl_mem), device_param->kernel_params_decompress[0]) == -1) return -1;
    if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_DECOMPRESS_FC], 1, sizeof (cl_mem), device_param->kernel_params_decompress[1]) == -1) return -1;
    if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_DECOMPRESS_FC], 2, sizeof (cl_mem), device_param->kernel_params_decompress[2]) == -1) return -1;

    if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_DECOMPRESS_FC_CO], 0, sizeof (cl_mem), device_param->kernel_params_decompress[0]) == -1) return -1;
    if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_DECOMPRESS_FC_CO], 1, sizeof (cl_mem), device_param->kernel_params_decompress[1]) == -1) return -1;
    if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_DECOMPRESS_FC_CO], 2, sizeof (cl_mem), device_param->kernel_params_decompress[2]) == -1) return -1;
  }

  char kernel_name[64] = { 0 };

  if (hashconfig->attack_exec == ATTACK_EXEC_INSIDE_KERNEL)
  {
    // A single-hash build compares against the one digest inside the kernel, which is a different
    // kernel from the one that walks a list, so the two families are named apart. Which of them a
    // session builds is hashconfig_kern_bits_init ()'s decision, read here as bits.

    const char sm = (hashconfig->opti_type & OPTI_TYPE_SINGLE_HASH) ? 's' : 'm';

    if (hashconfig->kern_bits & KERN_BIT_04)
    {
      snprintf (kernel_name, sizeof (kernel_name), "m%05u_%c%02d", kern_type, sm, 4);

      SETUP_KERNEL (HC_DEV_KERN_1, HC_DEV_PROGRAM_MAIN, kernel_name);
    }

    if (hashconfig->kern_bits & KERN_BIT_08)
    {
      snprintf (kernel_name, sizeof (kernel_name), "m%05u_%c%02d", kern_type, sm, 8);

      SETUP_KERNEL (HC_DEV_KERN_2, HC_DEV_PROGRAM_MAIN, kernel_name);
    }

    if (hashconfig->kern_bits & KERN_BIT_16)
    {
      snprintf (kernel_name, sizeof (kernel_name), "m%05u_%c%02d", kern_type, sm, 16);

      SETUP_KERNEL (HC_DEV_KERN_3, HC_DEV_PROGRAM_MAIN, kernel_name);
    }

    if (hashconfig->kern_bits & KERN_BIT_XX)
    {
      snprintf (kernel_name, sizeof (kernel_name), "m%05u_%cxx", kern_type, sm);

      SETUP_KERNEL (HC_DEV_KERN_4, HC_DEV_PROGRAM_MAIN, kernel_name);

      // hcwl fused decode: the recipe engine's multi-hash xx kernel has a fused sibling (m04000_fcwl in
      // OpenCL/m04000_a0-pure.cl) that decodes an .hcwl container and hashes inline. It is built only for
      // the multi-hash program (RECIPE_MXX_ONLY, i.e. sm == 'm') of the recipe mode (kern_type 4000), so
      // register it under the same condition, plus only the -a 0 straight attack (not slow-candidates): the
      // fused kernel is in the a0 program, so -a 1/3/6/7 compile a1/a3 programs without it and SETUP_KERNEL
      // would fail and drop the device. CUDA, HIP, and OpenCL; Metal and other attack modes use the decode
      // path (run_fcwl_fused () has no Metal launch block yet).

      if ((kern_type == 4000) && (sm == 'm') && (user_options->attack_mode == ATTACK_MODE_STRAIGHT) && (user_options->slow_candidates == false) && ((device_param->is_cuda == true) || (device_param->is_hip == true) || (device_param->is_opencl == true)))
      {
        SETUP_KERNEL (HC_DEV_KERN_FCWL, HC_DEV_PROGRAM_MAIN, "m04000_fcwl");

        device_param->hcwl_fused = true;
      }
    }

    // hcwl fused decode for NTLM (optimized program): m01000_fcwl decodes an .hcwl container and hashes
    // NTLM inline (OpenCL/m01000_a0-optimized.cl -- NTLM has no pure a0 kernel). It has no rule loop and
    // relies on the 27-byte NTLM single-block limit, so register it only for an -O straight run with no
    // rules on CUDA, HIP, and OpenCL (Metal uses the decode path). -r / -g NTLM falls back to the device
    // decode path, which applies the rules in the normal optimized kernel. This is the per-mode fused
    // example beside the generic recipe one above.

    if ((kern_type == 1000)
     && (hashconfig->opti_type & OPTI_TYPE_OPTIMIZED_KERNEL)
     && (user_options->attack_mode == ATTACK_MODE_STRAIGHT)
     && (user_options->slow_candidates == false)
     && (user_options->rp_files_cnt == 0) && (user_options->rp_gen == 0)
     && ((device_param->is_cuda == true) || (device_param->is_hip == true) || (device_param->is_opencl == true)))
    {
      SETUP_KERNEL (HC_DEV_KERN_FCWL, HC_DEV_PROGRAM_MAIN, "m01000_fcwl");

      device_param->hcwl_fused = true;
    }

    // the run kernels beside the single-hash ones, which run_kernel_slot () picks per mask

    if (run_kernels_wanted (hashcat_ctx) == true)
    {
      if (hashconfig->kern_bits & KERN_BIT_04)
      {
        snprintf (kernel_name, sizeof (kernel_name), "m%05u_r%02d", kern_type, 4);

        SETUP_KERNEL (HC_DEV_KERN_1R, HC_DEV_PROGRAM_MAIN, kernel_name);
      }

      if (hashconfig->kern_bits & KERN_BIT_08)
      {
        snprintf (kernel_name, sizeof (kernel_name), "m%05u_r%02d", kern_type, 8);

        SETUP_KERNEL (HC_DEV_KERN_2R, HC_DEV_PROGRAM_MAIN, kernel_name);
      }

      if (hashconfig->kern_bits & KERN_BIT_16)
      {
        snprintf (kernel_name, sizeof (kernel_name), "m%05u_r%02d", kern_type, 16);

        SETUP_KERNEL (HC_DEV_KERN_3R, HC_DEV_PROGRAM_MAIN, kernel_name);
      }
    }

    if (hashconfig->kern_bits & KERN_BIT_TM)
    {
      snprintf (kernel_name, sizeof (kernel_name), "m%05u_tm", kern_type);

      SETUP_KERNEL (HC_DEV_KERN_TM, HC_DEV_PROGRAM_MAIN, kernel_name);
    }
  }
  else
  {
    // kernel1

    snprintf (kernel_name, sizeof (kernel_name), "m%05u_init", kern_type);

    SETUP_KERNEL (HC_DEV_KERN_1, HC_DEV_PROGRAM_MAIN, kernel_name);

    // kernel2

    snprintf (kernel_name, sizeof (kernel_name), "m%05u_loop", kern_type);

    SETUP_KERNEL (HC_DEV_KERN_2, HC_DEV_PROGRAM_MAIN, kernel_name);

    // kernel3

    snprintf (kernel_name, sizeof (kernel_name), "m%05u_comp", kern_type);

    SETUP_KERNEL (HC_DEV_KERN_3, HC_DEV_PROGRAM_MAIN, kernel_name);

    if (hashconfig->kern_bits & KERN_BIT_LOOP_PREPARE)
    {
      // kernel2p

      snprintf (kernel_name, sizeof (kernel_name), "m%05u_loop_prepare", kern_type);

      SETUP_KERNEL (HC_DEV_KERN_2P, HC_DEV_PROGRAM_MAIN, kernel_name);
    }

    if (hashconfig->kern_bits & KERN_BIT_LOOP_EXTENDED)
    {
      // kernel2e

      snprintf (kernel_name, sizeof (kernel_name), "m%05u_loop_extended", kern_type);

      SETUP_KERNEL (HC_DEV_KERN_2E, HC_DEV_PROGRAM_MAIN, kernel_name);
    }

    // kernel12

    if (hashconfig->kern_bits & KERN_BIT_HOOK12)
    {
      snprintf (kernel_name, sizeof (kernel_name), "m%05u_hook12", kern_type);

      SETUP_KERNEL (HC_DEV_KERN_12, HC_DEV_PROGRAM_MAIN, kernel_name);
    }

    // kernel23

    if (hashconfig->kern_bits & KERN_BIT_HOOK23)
    {
      snprintf (kernel_name, sizeof (kernel_name), "m%05u_hook23", kern_type);

      SETUP_KERNEL (HC_DEV_KERN_23, HC_DEV_PROGRAM_MAIN, kernel_name);
    }

    // init2

    if (hashconfig->kern_bits & KERN_BIT_INIT2)
    {
      snprintf (kernel_name, sizeof (kernel_name), "m%05u_init2", kern_type);

      SETUP_KERNEL (HC_DEV_KERN_INIT2, HC_DEV_PROGRAM_MAIN, kernel_name);
    }

    // loop2 prepare

    if (hashconfig->kern_bits & KERN_BIT_LOOP2_PREPARE)
    {
      snprintf (kernel_name, sizeof (kernel_name), "m%05u_loop2_prepare", kern_type);

      SETUP_KERNEL (HC_DEV_KERN_LOOP2P, HC_DEV_PROGRAM_MAIN, kernel_name);
    }

    // loop2

    if (hashconfig->kern_bits & KERN_BIT_LOOP2)
    {
      snprintf (kernel_name, sizeof (kernel_name), "m%05u_loop2", kern_type);

      SETUP_KERNEL (HC_DEV_KERN_LOOP2, HC_DEV_PROGRAM_MAIN, kernel_name);
    }

    // init3

    if (hashconfig->kern_bits & KERN_BIT_INIT3)
    {
      snprintf (kernel_name, sizeof (kernel_name), "m%05u_init3", kern_type);

      SETUP_KERNEL (HC_DEV_KERN_INIT3, HC_DEV_PROGRAM_MAIN, kernel_name);
    }

    // loop3 prepare

    if (hashconfig->kern_bits & KERN_BIT_LOOP3_PREPARE)
    {
      snprintf (kernel_name, sizeof (kernel_name), "m%05u_loop3_prepare", kern_type);

      SETUP_KERNEL (HC_DEV_KERN_LOOP3P, HC_DEV_PROGRAM_MAIN, kernel_name);
    }

    // loop3

    if (hashconfig->kern_bits & KERN_BIT_LOOP3)
    {
      snprintf (kernel_name, sizeof (kernel_name), "m%05u_loop3", kern_type);

      SETUP_KERNEL (HC_DEV_KERN_LOOP3, HC_DEV_PROGRAM_MAIN, kernel_name);
    }

    // the auxiliary kernels this mode names, m<type>_aux1 upwards

    for (u32 aux_idx = 0; aux_idx < AUX_KERNEL_CNT; aux_idx++)
    {
      if ((hashconfig->kern_bits & (KERN_BIT_AUX1 << aux_idx)) == 0) continue;

      snprintf (kernel_name, sizeof (kernel_name), "m%05u_aux%u", kern_type, aux_idx + 1);

      SETUP_KERNEL (kern_run_to_slot (aux_kern_run[aux_idx]), HC_DEV_PROGRAM_MAIN, kernel_name);
    }
  }

  // MP start

  if (user_options->slow_candidates == true)
  {
  }
  else
  {
    if (user_options->attack_mode == ATTACK_MODE_BF)
    {
      // mp_l

      SETUP_KERNEL (HC_DEV_KERN_MP_L, HC_DEV_PROGRAM_MP, "l_markov");

      // mp_r

      SETUP_KERNEL (HC_DEV_KERN_MP_R, HC_DEV_PROGRAM_MP, "r_markov");

      if (hashconfig->kern_bits & KERN_BIT_TM)
      {
        if (device_param->is_opencl == true)
        {
          if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_TM], 0, sizeof (cl_mem), device_param->kernel_params_tm[0]) == -1) return -1;
          if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_TM], 1, sizeof (cl_mem), device_param->kernel_params_tm[1]) == -1) return -1;
        }
      }
    }
    else if (user_options->attack_mode == ATTACK_MODE_HYBRID)
    {
      SETUP_KERNEL (HC_DEV_KERN_MP, HC_DEV_PROGRAM_MP, "C_markov");
    }
  }

  if (user_options->slow_candidates == true)
  {
  }
  else
  {
    if (hashconfig->attack_exec == ATTACK_EXEC_INSIDE_KERNEL)
    {
      // nothing to do
    }
    else
    {
      SETUP_KERNEL (HC_DEV_KERN_AMP, HC_DEV_PROGRAM_AMP, "amp");

      if (device_param->is_opencl == true)
      {
        for (u32 i = 0; i < 5; i++)
        {
          if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_AMP], i, sizeof (cl_mem), device_param->kernel_params_amp[i]) == -1) return -1;
        }

        for (u32 i = 5; i < 6; i++)
        {
          if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_AMP], i, sizeof (cl_uint), device_param->kernel_params_amp[i]) == -1) return -1;
        }

        for (u32 i = 6; i < 7; i++)
        {
          if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_AMP], i, sizeof (cl_ulong), device_param->kernel_params_amp[i]) == -1) return -1;
        }

        for (u32 i = 7; i < 8; i++)
        {
          if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_AMP], i, sizeof (cl_uint), device_param->kernel_params_amp[i]) == -1) return -1;
        }
      }
    }
  }

  return 0;
}

#if defined (__APPLE__)
#endif // __APPLE__

#if defined (__APPLE__)
#endif // __APPLE__

void backend_session_context_reset (hashcat_ctx_t *hashcat_ctx)
{
  // workaround for context bug (CUDA)
  // unclear if needded for other runtimes too
  // can be reproduced by setting src/benchmark.c to only: 17200, 15700, -1 and then -b
  // reason is that the spilling buffer is not free'd by the runtime after use and we have no control over this buffer
  // dropping the context seem to release it

  backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  if (backend_ctx->enabled == false) return;

  for (int backend_devices_idx = 0; backend_devices_idx < backend_ctx->backend_devices_cnt; backend_devices_idx++)
  {
    hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

    if (device_param->skipped == true) continue;

    if (device_param->is_cuda == true)
    {
      hc_cuCtxDestroy (hashcat_ctx, device_param->cuda_context);

      device_param->cuda_context = NULL;

      // hc_cuCtxCreate () leaves the handle untouched when it fails, so it is cleared above rather
      // than relied on here. The device also has to be skipped: the caller goes straight on to
      // backend_session_begin (), which would otherwise push the context that was just destroyed.

      if (hc_cuCtxCreate (hashcat_ctx, &device_param->cuda_context, CU_CTX_SCHED_BLOCKING_SYNC, device_param->cuda_device) == -1)
      {
        device_param->skipped = true;

        backend_ctx->cuda_devices_active--;
        backend_ctx->backend_devices_active--;

        continue;
      }

      // Same reason as in enumeration: the new context is current on this thread as well as created,
      // so it has to come back off. This runs once per outer loop iteration, so leaving it on would
      // add a device's worth of stale entries to the main thread's stack every round.

      CUcontext cuda_context_unused;

      hc_cuCtxPopCurrent (hashcat_ctx, &cuda_context_unused);
    }
  }
}

// Set HASHCAT_MEMORY to print how the per-device memory budget was spent. It answers the question a
// remote report cannot: which buffer grew, and how much of the budget was reserve rather than a real
// allocation. Off by default and it costs nothing when off.

static bool memory_debug_enabled (void)
{
  static int cache = -1;

  return hc_env_flag ("HASHCAT_MEMORY", &cache);
}

// A hashcat process cannot see a second one running against this same device, nor what that one is
// about to take, so both size themselves to the whole card and the sum is what the card cannot
// serve. Set HASHCAT_DEVICE_MEM_LIMIT, in MiB, to hand one process its own share of the card.

static u64 device_mem_limit (void)
{
  static i64 cache = -1;

  const u64 result = hc_env_mib ("HASHCAT_DEVICE_MEM_LIMIT", &cache);

  return result;
}

// Set HASHCAT_FORCE_NO_INLINE to build the kernels with -D FORCE_NO_INLINE, which forces the
// DECLSPEC helpers out-of-line (see OpenCL/inc_vendor.h). It exists for runtimes that need minutes
// to compile a kernel whose helpers all get inlined into one huge function. It costs runtime
// throughput, so it is off by default and is a knob the user turns rather than a built-in default.

static bool force_no_inline_enabled (void)
{
  static int cache = -1;

  return hc_env_flag ("HASHCAT_FORCE_NO_INLINE", &cache);
}

// How many active devices share one physical device.
//
// A bridge clones its host device once per unit, and --backend-devices-virtmulti does the same on
// request, but device_available_mem describes the physical device. Every clone would otherwise budget
// against the whole of it, so N clones plan to use N times what exists. Returns 1 for an ordinary
// device, which leaves its budget exactly as it was.

static u32 backend_device_sharers (const backend_ctx_t *backend_ctx, const hc_device_param_t *device_param)
{
  u32 sharers = 0;

  for (int backend_devices_idx = 0; backend_devices_idx < backend_ctx->backend_devices_cnt; backend_devices_idx++)
  {
    const hc_device_param_t *other_param = &backend_ctx->devices_param[backend_devices_idx];

    if (other_param->skipped == true) continue;

    if (device_param->is_cuda == true)
    {
      if (other_param->is_cuda == false) continue;
      if (other_param->cuda_device != device_param->cuda_device) continue;
    }
    else if (device_param->is_hip == true)
    {
      if (other_param->is_hip == false) continue;
      if (other_param->hip_device != device_param->hip_device) continue;
    }
    else if (device_param->is_opencl == true)
    {
      if (other_param->is_opencl == false) continue;
      if (other_param->opencl_device != device_param->opencl_device) continue;
    }
    #if defined (__APPLE__)
    else if (device_param->is_metal == true)
    {
      if (other_param->is_metal == false) continue;
      if (other_param->metal_device != device_param->metal_device) continue;
    }
    #endif
    else
    {
      continue;
    }

    sharers++;
  }

  const u32 result = MAX (sharers, 1);

  return result;
}

// Whether the feed's bytes are worth offering to this device rather than copying them, through
// newBufferWithBytesNoCopy on Metal and CL_MEM_USE_HOST_PTR on OpenCL. Both want the pointer page
// aligned, which is why the feed aligns the pool.
//
// Offering is not the same as being taken. On Metal the storage mode asked for is not always the one
// given, and hc_mtlCreateBuffer () answers in mem->buf_host which of the two it did, so the copy is
// decided from that rather than from anything guessed here. What this answers is only whether there
// is any point in offering, which is a property of the memory and not of the device.

static bool pcfg_pool_shared (const hc_device_param_t *device_param)
{
  if (device_param->device_host_unified_memory == 0) return false;

  if (device_param->is_metal  == true) return true;
  if (device_param->is_opencl == true) return true;

  return false;
}

// What one device can hold of the pool, and the largest piece it will take at a time. The two are
// different bounds, and reading the second as if it were also the first splits a pool the device
// would have taken whole.
//
// An eighth of the free memory is kept back rather than the launch floor, because what the run needs
// beside the pool is elastic: measured on an RTX 4080 with the shipped ruleset, whose pool is 17 MiB,
// the same attack held 264 MiB of device memory at an accel of 1 and 3970 MiB at the accel autotune
// settled on. Leaving only the floor starts a run that crawls. Free memory is divided the way the
// memory check further down divides it, because every device on one physical device allocates its own
// copy of the pool.
//
// Worked out once and kept: the feed is told this before it packs the pool and the split below checks
// against it, and reading device_available_mem again in between moved the answer by more than the
// margin the two leave. Kept for the process rather than the session, so a later session reuses the
// low answer rather than the one it would get with the first pool given back.

static u64 pcfg_pool_budget (hc_device_param_t *device_param, const u32 sharers, u64 *part_max)
{
  if (device_param->size_pcfg_pool_budget != 0)
  {
    *part_max = device_param->size_pcfg_pool_part_max;

    return device_param->size_pcfg_pool_budget;
  }

  u64 total = device_param->device_maxmem_alloc * PCFG_POOL_PARTS;

  // The feed keeps its pool for the whole run, so a device that is not offered those bytes holds a
  // second copy, and on unified memory that second copy comes out of this budget too. Offered and
  // taken are not the same, and this runs before any buffer exists, so a device that is offered the
  // pointer and declines it holds a copy this did not count.

  const bool twice = (device_param->device_host_unified_memory == 1) && (pcfg_pool_shared (device_param) == false);

  if (twice == true) total /= 2;

  if (device_param->device_available_mem != 0)
  {
    const u64 avail = device_param->device_available_mem / sharers;

    const u64 keep_launch = avail / 8;

    const u64 keep_floor  = device_param->device_global_mem / 100;

    const u64 keep = (keep_launch > keep_floor) ? keep_launch : keep_floor;

    u64 free = (avail > keep) ? (avail - keep) : 0;

    if (twice == true) free /= 2;

    if (free < total) total = free;
  }

  u64 part = device_param->device_maxmem_alloc;

  if (total < part) part = total;

  // Whole pages, which is what both wrappers ask before they read the feed's bytes instead of a copy.
  // Not powers of two: rounding down to one threw away up to half of what the device offered.

  const u64 grain = PCFG_POOL_ALIGN;

  *part_max = (part / grain) * grain;

  u64 budget = (total / grain) * grain;

  // A part is a whole number of pages, so on a device whose ceiling is not one the parts hold a page
  // less than the raw budget. Reporting the raw one asks the split for a part more than there are.

  const u64 fits = *part_max * PCFG_POOL_PARTS;

  if (budget > fits) budget = fits;

  device_param->size_pcfg_pool_budget   = budget;
  device_param->size_pcfg_pool_part_max = *part_max;

  return budget;
}

// The same answer for a caller outside this file. generic.c asks it of every device that will run,
// before the feed packs anything, because the smallest of them is what the pool has to fit in.

u64 backend_pcfg_pool_budget (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, u64 *part_max)
{
  const u32 sharers = backend_device_sharers (hashcat_ctx->backend_ctx, device_param);

  return pcfg_pool_budget (device_param, sharers, part_max);
}

// Where a part's bytes already are, for a device that can read them there. Nothing for a device that
// cannot, and nothing for the parts past the end of the pool, which are placeholders a kernel argument
// needs rather than anything a read reaches.

static void *pcfg_pool_part_host (const hashcat_ctx_t *hashcat_ctx, const hc_device_param_t *device_param, const u32 i)
{
  if (hashcat_ctx->user_options_extra->attack_kern != ATTACK_KERN_PCFG) return NULL;

  if (pcfg_pool_shared (device_param) == false) return NULL;

  if (i >= device_param->pcfg_pool_parts) return NULL;

  const u8 *pool = (const u8 *) hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE].dev_pool;

  if (pool == NULL) return NULL;

  const u64 at = (u64) i * device_param->size_pcfg_pool_part;

  const u8 *base = pool + at;

  return (void *) base;
}

// Whether one part's bytes still have to be sent to the device. Where the buffer was handed the
// host's own pointer and took it, there are no bytes to send. Metal reports that per buffer rather
// than once for the device, because the storage mode given is not always the one requested.

static bool pcfg_pool_part_needs_upload (MAYBE_UNUSED const hc_device_param_t *device_param, MAYBE_UNUSED const u32 i)
{
  if (pcfg_pool_shared (device_param) == false) return true;

  #if defined (__APPLE__)
  if (device_param->is_metal == true) return (device_param->d_pcfg_pool[i].metal.buf_host == 0);
  #endif

  return false;
}

// How large the buffer for one part is. Every part is a kernel argument whether the pool reaches it
// or not, and an argument has to be a buffer the device can read, so a part past the end is made as
// small as one gets rather than left unallocated.

static u64 pcfg_pool_part_size (const hc_device_param_t *device_param, const u64 size_pcfg_pool, const u32 i)
{
  if (i >= device_param->pcfg_pool_parts) return 4;

  const u64 at = (u64) i * device_param->size_pcfg_pool_part;

  const u64 left = size_pcfg_pool - at;

  const u64 size = (left < device_param->size_pcfg_pool_part) ? left : device_param->size_pcfg_pool_part;

  return size;
}

// Whether this device keeps the deepest position of an OMEN walk in scalars. The walk holds its state
// in arrays indexed by the step and the lanes of a wave sit at steps that disagree, so those reads
// scatter; holding the deepest one in scalars puts the access every step makes first at one offset for
// the whole wave, which pays only where the last level cache cannot hold what the lanes have in
// flight. L2 divided by compute units rather than L2 alone, so it does not simply track device size.

#define PCFG_OMEN_TOPREG_L2_PER_UNIT (256 * 1024)

static u32 pcfg_omen_topreg (const hc_device_param_t *device_param)
{
  if (device_param->device_l2_cache_source == L2_SOURCE_UNKNOWN) return 0;
  if (device_param->device_l2_cache_size == 0) return 0;
  if (device_param->device_processors == 0) return 0;

  const u64 per_unit = device_param->device_l2_cache_size / device_param->device_processors;

  return (per_unit < PCFG_OMEN_TOPREG_L2_PER_UNIT) ? 1 : 0;
}

// How many buffers this device takes the pool in, and how large each is. Returns -1 where it cannot
// take it at all, which the caller reads as one device out of the run rather than the end of it.

static int pcfg_pool_split (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u64 size_pcfg_pool)
{
  u64 part_max = 0;

  const u64 total = pcfg_pool_budget (device_param, backend_device_sharers (hashcat_ctx->backend_ctx, device_param), &part_max);

  // A total of nothing is refused rather than exempted. It means the device has no room for the pool,
  // which is what the message says, and there is no case where zero has to mean unknown.

  if (size_pcfg_pool > total)
  {
    event_log_warning (hashcat_ctx, "* Device #%u: the pcfg pool needs %" PRIu64 " MiB and this device can spare %" PRIu64 " MiB.", device_param->device_id + 1, size_pcfg_pool / (1024 * 1024), total / (1024 * 1024));

    return -1;
  }

  u64 part = (size_pcfg_pool > 0) ? size_pcfg_pool : 4;

  if ((part_max != 0) && (part > part_max))
  {
    // As few parts as the ceiling on one allows, and then cut equal instead of filling each part to
    // that ceiling. Equal parts leave no sliver at the end and stay under the ceiling either way.

    const u64 n = (size_pcfg_pool + part_max - 1) / part_max;

    part = (((size_pcfg_pool + n - 1) / n) + (PCFG_POOL_ALIGN - 1)) & ~((u64) (PCFG_POOL_ALIGN - 1));
  }

  // Everything a walk reads per step other than a weight goes straight to the first part rather than
  // through the search that finds a part, so the first part has to reach at least as far as the feed
  // says. Where equal parts would cut below that line, take fewer and larger ones instead. A device
  // whose ceiling on one part is under the line cannot hold the escape and steps aside, the same way
  // it does when the pool will not fit at all.

  const u64 lo = hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE].global_ctx.dev_pool_lo;

  if ((lo != 0) && (part < lo))
  {
    u64 want = (lo + (PCFG_POOL_ALIGN - 1)) & ~((u64) (PCFG_POOL_ALIGN - 1));

    if ((part_max != 0) && (want > part_max)) want = part_max;

    if (want < lo)
    {
      event_log_warning (hashcat_ctx, "* Device #%u: the escape's tables want %" PRIu64 " MiB in one buffer and this device allows %" PRIu64 " MiB.", device_param->device_id + 1, (lo + (1024 * 1024) - 1) / (1024 * 1024), part_max / (1024 * 1024));

      return -1;
    }

    part = want;
  }

  device_param->size_pcfg_pool_part = part;
  device_param->pcfg_pool_parts     = (u32) ((size_pcfg_pool + part - 1) / part);

  if (device_param->pcfg_pool_parts == 0) device_param->pcfg_pool_parts = 1;

  if (device_param->pcfg_pool_parts > PCFG_POOL_PARTS)
  {
    event_log_warning (hashcat_ctx, "* Device #%u: the pcfg pool needs %u buffers and this device allows %u.", device_param->device_id + 1, device_param->pcfg_pool_parts, PCFG_POOL_PARTS);

    return -1;
  }

  // Say what the split came to where there is one, so that the size a device could not hold in one
  // piece and the sizes it was cut into are both on the screen rather than inferred from the run not
  // having failed. A single buffer holds the whole pool the feed already reported, so there is
  // nothing there this would add.

  if ((device_param->pcfg_pool_parts > 1) && (hashcat_ctx->user_options->quiet == false))
  {
    char sizes[128];

    int sizes_len = 0;

    for (u32 i = 0; i < device_param->pcfg_pool_parts; i++)
    {
      const u64 sz = pcfg_pool_part_size (device_param, size_pcfg_pool, i);

      sizes_len += snprintf (sizes + sizes_len, sizeof (sizes) - sizes_len, "%s%" PRIu64 " MiB", (i > 0) ? ", " : "", sz / (1024 * 1024));

      if (sizes_len >= (int) sizeof (sizes)) break;
    }

    event_log_info (hashcat_ctx, "* Device #%u: pcfg pool of %" PRIu64 " MiB in %u buffers of %s", device_param->device_id + 1, size_pcfg_pool / (1024 * 1024), device_param->pcfg_pool_parts, sizes);
  }

  return 0;
}

// The memory a device reports in use, read again until a process that has just ended has given its
// own back.
//
// The driver returns an ended process's memory in steps of several GiB over a few hundred
// milliseconds, and a hashcat started right after another one gets here before the last step. Taken
// at face value, that reading budgets around memory that is about to be free: back to back scrypt
// runs on an RX 7900 XTX ran at 60 percent. So a reading above the warning threshold is repeated
// every 50 ms while it keeps falling, and taken once it has held for 300 ms. A device whose memory
// is really in use pays those 300 ms once.

#define MEMORY_USED_HIGH        0.15
#define MEMORY_USED_SETTLE_STEP 50000
#define MEMORY_USED_SETTLE_HOLD 6
#define MEMORY_USED_SETTLE_MAX  40

static u64 memory_used_settled (hashcat_ctx_t *hashcat_ctx, const hc_device_param_t *device_param)
{
  const u64 high = (u64) (device_param->device_global_mem * MEMORY_USED_HIGH);

  u64 used = hm_get_memoryused_with_devices_idx (hashcat_ctx, device_param->device_id);

  u32 held = 0;

  for (u32 i = 0; i < MEMORY_USED_SETTLE_MAX; i++)
  {
    if (used <= high) break;

    if (held >= MEMORY_USED_SETTLE_HOLD) break;

    usleep (MEMORY_USED_SETTLE_STEP);

    const u64 again = hm_get_memoryused_with_devices_idx (hashcat_ctx, device_param->device_id);

    if (again >= used)
    {
      held++;

      continue;
    }

    used = again;
    held = 0;
  }

  return used;
}

// kernel_accel_max bounds the work items of a launch rather than -n on its own, the same way it does
// in the alias pass further down and in autotune3 (). The buffers hold
// device_processors * kernel_threads_max * kernel_accel_max of them, so the accel that fits them
// moves inversely with the group size, and autotune raises its own accel ceiling by that ratio
// whenever it settles below kernel_threads_max. A -T below kernel_threads_max is a user asking for
// the same trade.
//
// Without -T the group size autotune starts from is kernel_threads_max, so the flat ceiling comes
// back. A mode with OPTS_TYPE_THREAD_MULTI_DISABLE is sized with one thread rather than with
// kernel_threads_max, which keeps its accel out of the product.

static u32 accel_product_ceiling (const hashconfig_t *hashconfig, const user_options_t *user_options, const hc_device_param_t *device_param, const u32 flat)
{
  if (user_options->kernel_threads_chgd == false) return flat;

  if ((hashconfig->opts_type & OPTS_TYPE_THREAD_MULTI_DISABLE) != 0) return flat;

  if (device_param->kernel_threads_max == 0) return flat;

  const u32 threads = user_options->kernel_threads;

  if (threads == 0) return flat;
  if (threads >= device_param->kernel_threads_max) return flat;

  const u64 workitems = (u64) device_param->kernel_accel_max * (u64) device_param->kernel_threads_max;

  const u64 ceiling = MIN (workitems / threads, (u64) KERNEL_ACCEL_MAX_CANDIDATES);

  const u32 widened = (u32) MAX ((u64) flat, ceiling);

  return widened;
}

// The build options carry the install path, and nothing here bounds its length. snprintf () returns
// the length it wanted rather than the length it wrote, so a running sum of its results can pass the
// end of the buffer, and the next size argument then wraps. An append that does not fit leaves the
// length at or past the end, every later append is skipped, and the caller checks once.

static __attribute__ ((format (__MINGW_PRINTF_FORMAT, 4, 5))) void build_options_append (char *buf, const size_t buf_sz, size_t *buf_len, const char *fmt, ...)
{
  if (*buf_len >= buf_sz) return;

  va_list ap;

  va_start (ap, fmt);

  const int len = vsnprintf (buf + *buf_len, buf_sz - *buf_len, fmt, ap);

  va_end (ap);

  if (len < 0)
  {
    *buf_len = buf_sz;

    return;
  }

  *buf_len += (size_t) len;
}

int backend_session_begin (hashcat_ctx_t *hashcat_ctx)
{
  const bitmap_ctx_t         *bitmap_ctx          = hashcat_ctx->bitmap_ctx;
  const folder_config_t      *folder_config       = hashcat_ctx->folder_config;
  const hashconfig_t         *hashconfig          = hashcat_ctx->hashconfig;
  const hashes_t             *hashes              = hashcat_ctx->hashes;
  const mask_ctx_t           *mask_ctx            = hashcat_ctx->mask_ctx;
  const module_ctx_t         *module_ctx          = hashcat_ctx->module_ctx;
        backend_ctx_t        *backend_ctx         = hashcat_ctx->backend_ctx;
  const straight_ctx_t       *straight_ctx        = hashcat_ctx->straight_ctx;
  const user_options_extra_t *user_options_extra  = hashcat_ctx->user_options_extra;
  const user_options_t       *user_options        = hashcat_ctx->user_options;

  if (backend_ctx->enabled == false) return 0;

  u64 size_total_host_all = 0;

  u32 hardware_power_all = 0;

  int backend_memory_hit_warnings    = 0;

  bool memory_hit_shared_reported    = false;
  int backend_runtime_skip_warnings  = 0;
  int backend_kernel_build_warnings  = 0;
  int backend_kernel_create_warnings = 0;
  int backend_extra_size_warning     = 0;

  backend_ctx->memory_hit_warning    = false;
  backend_ctx->runtime_skip_warning  = false;
  backend_ctx->kernel_build_warning  = false;
  backend_ctx->kernel_create_warning = false;
  backend_ctx->extra_size_warning    = false;
  backend_ctx->mixed_warnings        = false;

  // A device can be dropped for good after enumeration, see backend_session_context_reset (). With
  // none left the warnings below would all hold for zero devices and name a reason there is not.

  if (backend_ctx->backend_devices_active == 0)
  {
    event_log_error (hashcat_ctx, "No devices found/left.");

    return -1;
  }

  // A benchmark runs each hash mode as a session of its own on the same devices, so the state one
  // session leaves on a device must not carry over to the next. The tuning saved for the next round of
  // an attack would be restored for the next hash mode whenever the loop bounds agree. That hash mode
  // would then launch at a thread count and accel its buffers were not sized for. Every mode that
  // builds its own tuning rows would take another 34 percent off the free memory estimate. One refusal
  // for memory would keep the device out of every hash mode after it.

  for (int backend_devices_idx = 0; backend_devices_idx < backend_ctx->backend_devices_cnt; backend_devices_idx++)
  {
    hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

    device_param->kernel_accel_prev     = 0;
    device_param->kernel_loops_prev     = 0;
    device_param->kernel_threads_prev   = 0;
    device_param->kernel_loops_min_prev = 0;
    device_param->kernel_loops_max_prev = 0;

    device_param->device_available_mem        = device_param->device_available_mem_init;
    device_param->device_available_mem_source = device_param->device_available_mem_source_init;

    device_param->memory_hit_shared = false;
  }

  // the comb table of the secp256k1 raw-key modes is identical for every device, build it once

  if (hashconfig->opts_type & OPTS_TYPE_SECP256K1_GTABLE)
  {
    backend_ctx->secp256k1_gtable_host = secp256k1_comb_table_build ();
  }

  for (int backend_devices_idx = 0; backend_devices_idx < backend_ctx->backend_devices_cnt; backend_devices_idx++)
  {
    /**
     * host buffer
     */

    hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

    if (device_param->skipped == true) continue;

    // Once a device sharing this physical device has been refused for want of memory, stop setting up
    // the rest of them.
    //
    // The memory check sits at the END of this loop body, but almost everything before it costs memory
    // that is never given back: a runtime context, a built program, the kernels. So carrying on after a
    // refusal spends more of exactly what just ran out, and makes the next device likelier to fail than
    // the one before it. Worse, the spending happens whether or not the device is then accepted, so a
    // run can be killed by the setup of devices it had already decided not to use.
    //
    // Only devices sharing the physical device are held back. A second, unrelated device has its own
    // memory and its own reason to be tried.

    if (device_param->memory_hit_shared == true)
    {
      device_param->skipped_warning = true;

      // Counted like a device that hit the limit itself, because that is what it would have done. The
      // aggregate check at the end of this function compares this total against the active device count
      // to decide whether NOTHING came up, and holding these back silently would hide that case.

      backend_memory_hit_warnings++;

      // Said once. One line explaining that the rest were held back is useful; ten identical lines are
      // the noise this change exists to remove.

      if (memory_hit_shared_reported == false)
      {
        event_log_warning (hashcat_ctx, "* Device #%u and the later units on this device were not initialised, because memory ran out before them.", device_param->device_id + 1);

        memory_hit_shared_reported = true;
      }

      continue;
    }

    EVENT_DATA (EVENT_BACKEND_DEVICE_INIT_PRE, &backend_devices_idx, sizeof (int));

    const int device_id = device_param->device_id;

    /**
     * Query used memory from the device using low-level API and update device_available_mem
     * If there's no low-level API available we will silently ignore
     */

    u64 used_bytes = memory_used_settled (hashcat_ctx, device_param);

    #if defined (__APPLE__)
    if ((used_bytes == 0) && (device_param->is_metal == true))
    {
      size_t mem_free = 0;

      if ((hc_mtlDeviceMemFree (hashcat_ctx, &mem_free, device_param->metal_device) == 0) && ((u64) mem_free < device_param->device_global_mem)) used_bytes = device_param->device_global_mem - (u64) mem_free;
    }
    #endif

    if (used_bytes)
    {
      device_param->device_available_mem = MIN (device_param->device_available_mem, device_param->device_global_mem - used_bytes);
    }

    /**
     * module depending checks
     */

    device_param->skipped_warning = false;

    if (module_ctx->module_unstable_warning != MODULE_DEFAULT)
    {
      const bool unstable_warning = module_ctx->module_unstable_warning (hashconfig, user_options, user_options_extra, device_param);

      if ((unstable_warning == true) && (user_options->force == false))
      {
        char runtime_name[7];

        memset (runtime_name, 0, sizeof (runtime_name));

        if (device_param->is_cuda   == true) memcpy (runtime_name, "CUDA", 4);
        if (device_param->is_hip    == true) memcpy (runtime_name, "HIP", 3);
        #if defined (__APPLE__)
        if (device_param->is_metal  == true) memcpy (runtime_name, "Metal", 5);
        #endif
        if (device_param->is_opencl == true) memcpy (runtime_name, "OpenCL", 6);

        event_log_warning (hashcat_ctx, "* Device #%u: Skipping (hash-mode %u)", device_id + 1, hashconfig->hash_mode);
        event_log_warning (hashcat_ctx, "             This is due to a known %s runtime and/or device driver issue (not a hashcat issue)", runtime_name);
        event_log_warning (hashcat_ctx, "             You can use --force to override, but do not report related errors.");
        event_log_warning (hashcat_ctx, NULL);

        backend_runtime_skip_warnings++;

        device_param->skipped_warning = true;
        continue;
      }
    }

    // What the fixed buffers will come to, for a module that sizes its launch in the tuning-db block
    // below. See the comment on size_fixed_pre in include/types.h for why this is summed twice and
    // where the two can differ.

    {
      const u32 aligned_rules_pre = MAX (MAX (straight_ctx->kernel_rules_cnt, hashconfig->kernel_loops_min), KERNEL_RULES);

      const bool css_in_use_pre = (user_options_extra->attack_kern != ATTACK_KERN_STRAIGHT) ? true : false;

      const u32 markov_css_cnt_pre = (mask_ctx->enabled == true) ? mask_ctx->sp_pw_max_used * CHARSIZ : 0;

      device_param->size_fixed_pre
        = (bitmap_ctx->bitmap_size * 8)
        + ((u64) hashes->digests_cnt * sizeof (plain_t))
        + ((u64) hashes->digests_cnt * (u64) hashconfig->dgst_size)
        + ((u64) hashes->digests_cnt * sizeof (u32))
        + ((u64) hashes->salts_cnt   * sizeof (salt_t))
        + ((u64) hashes->digests_cnt * hashconfig->esalt_size)
        + sizeof (u32)
        + ((u64) aligned_rules_pre * sizeof (kernel_rule_t))
        + ((u64) KERNEL_RULES      * sizeof (kernel_rule_t))
        + ((css_in_use_pre == true) ? SP_PW_MAX * sizeof (cs_t) : 4)
        + (((css_in_use_pre == true) && (markov_css_cnt_pre > 0)) ? markov_css_cnt_pre * sizeof (cs_t) : 4)
        + (32 * sizeof (bs_word_t))
        + sizeof (kernel_param_t);
    }

    /**
     * tuning db
     */

    const cl_uint tuningdb_vendor_id = device_param->opencl_device_vendor_id;

    if (module_ctx->module_extra_tuningdb_block != MODULE_DEFAULT)
    {
      // We need this because we can't trust CUDA/HIP to give us the real free device memory
      // The only way to do so is through low level APIs

      const u64 used_bytes = hm_get_memoryused_with_devices_idx (hashcat_ctx, device_id);

      if (used_bytes)
      {
        const u64 new_left = device_param->device_global_mem - used_bytes;

        if (used_bytes > (device_param->device_global_mem * MEMORY_USED_HIGH))
        {
          event_log_warning (hashcat_ctx, "* Device #%u: High memory usage by desktop or other apps detected: %" PRIu64 "/%" PRIu64, device_id + 1, used_bytes, device_param->device_global_mem);
          event_log_warning (hashcat_ctx, "             Performance is capped at %.2f%%", ((double) new_left / device_param->device_global_mem) * 100);
        }

        device_param->device_available_mem        = MIN (device_param->device_available_mem, new_left);
        device_param->device_available_mem_source = MEM_SOURCE_HWMON;
      }
      else
      {
        if (user_options->hwmon == false)
        {
          if (user_options->machine_readable == false)
          {
            event_log_warning (hashcat_ctx, "* Device #%u: The hardware monitor was disabled, but it is the only reliable method to query actual free memory.", device_id + 1);
            event_log_warning (hashcat_ctx, "             Falling back to an estimate based on the physical device size.");
            event_log_warning (hashcat_ctx, NULL);
          }
        }

        // The hardware monitor is not the only thing that can answer this. cuMemGetInfo (), hipMemGetInfo ()
        // and CL_DEVICE_GLOBAL_FREE_MEMORY_AMD all report free memory directly, and all of them track
        // other processes. Where one of those produced the figure there is nothing to guess at, and
        // padding it throws away a third of the card: on a memory-bound argon2 that is a third of the
        // speed, measured, and on an unpadded 1 GiB-per-lane LUKS2 attack it is a third of the lanes.
        //
        // So the reserve now applies only when the figure really is an estimate.

        const bool mem_is_measured = (device_param->device_available_mem_source != MEM_SOURCE_UNKNOWN);

        if (mem_is_measured == false)
        {
          const u64 device_available_mem_sav = device_param->device_available_mem;

          const u64 device_available_mem_new = device_available_mem_sav - (device_available_mem_sav * 0.34);

          if (user_options->machine_readable == false)
          {
            const u64 MiB = 1024 * 1024;

            event_log_warning (hashcat_ctx, "* Device #%u: This system does not offer any reliable method to query actual free memory. Estimated base: %" PRIu64 " MiB", device_id + 1, device_available_mem_sav / MiB);
            event_log_warning (hashcat_ctx, "             Assuming normal desktop activity, reducing estimate by 34%%: %" PRIu64 " MiB", device_available_mem_new / MiB);
            event_log_warning (hashcat_ctx, "             This can hurt performance drastically, especially on memory-heavy algorithms.");
            event_log_warning (hashcat_ctx, "             Install a hardware monitor, or use a runtime that reports free memory, to avoid the estimate.");
            event_log_warning (hashcat_ctx, NULL);
          }

          device_param->device_available_mem = device_available_mem_new;
        }
      }

      // The module sizes its launch from device_available_mem in the hook below, scrypt and argon2
      // among them, so the share has to be taken before it runs. Taken only after it, as it is for
      // every other mode further down, the hook sizes for the whole card and the share then refuses
      // the buffer that sizing asked for.

      const u64 mem_limit = device_mem_limit ();

      if (mem_limit != 0) device_param->device_available_mem = MIN (device_param->device_available_mem, mem_limit);

      u32 _kernel_accel = 0;

      if (user_options->kernel_accel_chgd == true)
      {
        _kernel_accel = user_options->kernel_accel;
      }
      else
      {
        tuning_db_entry_t *tuningdb_entry = tuning_db_search (hashcat_ctx, device_param->device_name, device_param->device_id, device_param->opencl_device_type, tuningdb_vendor_id, user_options_extra->attack_kern, hashconfig->hash_mode);

        if (tuningdb_entry != NULL) _kernel_accel = tuningdb_entry->kernel_accel;

        // 'N' is stored as -1, which the hook would take as an accel of 4294967295

        if (_kernel_accel == (u32) -1) _kernel_accel = device_param->device_processors;
      }

      // The module builds the block on the heap for this device and hands it over, so it is parsed in
      // place and freed here.

      char *lines_buf = module_ctx->module_extra_tuningdb_block (hashconfig, user_options, user_options_extra, backend_ctx, hashes, device_id, _kernel_accel);

      char *saveptr = NULL;

      char *next = strtok_r (lines_buf, "\n", &saveptr);

      int line_num = 0;

      do
      {
        line_num++;

        const size_t line_len = strlen (next);

        if (line_len == 0) continue;

        if (next[0] == '#') continue;

        char *search_name = NULL;

        hc_asprintf (&search_name, "MODULE_%02d_%s", device_param->device_id, next);

        if (tuning_db_reserve (hashcat_ctx) == false)
        {
          event_log_error (hashcat_ctx, "module_extra_tuningdb_block: Cannot allocate memory for line %d.", line_num);

          hcfree (search_name);

          hcfree (lines_buf);

          return -1;
        }

        tuning_db_process_line (hashcat_ctx, search_name, "module_extra_tuningdb_block", line_num);

        hcfree (search_name);

      } while ((next = strtok_r ((char *) NULL, "\n", &saveptr)) != NULL);

      hcfree (lines_buf);

      // todo: print loaded 'cnt' message

      // sort the database

      tuning_db_t *tuning_db = hashcat_ctx->tuning_db;

      qsort (tuning_db->alias_buf, tuning_db->alias_cnt, sizeof (tuning_db_alias_t), sort_by_tuning_db_alias);
      qsort (tuning_db->entry_buf, tuning_db->entry_cnt, sizeof (tuning_db_entry_t), sort_by_tuning_db_entry);
    }

    // The share is taken once the readings and the estimate above are settled, so a figure the
    // launcher states outright is not cut a second time by the desktop estimate. The clone budget
    // further down divides whatever is left here, so a run that also splits the device virtually
    // keeps both divisions.

    const u64 mem_limit = device_mem_limit ();

    if (mem_limit != 0) device_param->device_available_mem = MIN (device_param->device_available_mem, mem_limit);

    // vector_width

    int vector_width = 0;

    if (user_options->backend_vector_width_chgd == false)
    {
      // tuning db

      tuning_db_entry_t *tuningdb_entry;

      if (user_options->slow_candidates == true)
      {
        tuningdb_entry = tuning_db_search (hashcat_ctx, device_param->device_name, device_param->device_id, device_param->opencl_device_type, tuningdb_vendor_id, ATTACK_KERN_STRAIGHT, hashconfig->hash_mode);
      }
      else
      {
        tuningdb_entry = tuning_db_search (hashcat_ctx, device_param->device_name, device_param->device_id, device_param->opencl_device_type, tuningdb_vendor_id, user_options_extra->attack_kern, hashconfig->hash_mode);
      }

      if (tuningdb_entry == NULL || tuningdb_entry->vector_width == -1)
      {
        if (hashconfig->opti_type & OPTI_TYPE_USES_BITS_64)
        {
          if (device_param->is_cuda == true)
          {
            // cuda does not support this query

            vector_width = 1;
          }

          if (device_param->is_hip == true)
          {
            // hip does not support this query

            vector_width = 1;
          }

          #if defined (__APPLE__)
          if (device_param->is_metal == true)
          {
            // Metal does not support this query

            vector_width = 1;
          }
          #endif

          if (device_param->is_opencl == true)
          {
            // For CPU we can ask the runtime
            // For GPUs we want to be more selective and we will use the tuning db

            vector_width = 1;

            if (device_param->opencl_device_type & CL_DEVICE_TYPE_CPU)
            {
              if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_NATIVE_VECTOR_WIDTH_LONG, sizeof (vector_width), &vector_width, NULL) == -1)
              {
                device_skip (device_param, "clGetDeviceInfo() failed");

                continue;
              }
            }
          }
        }
        else
        {
          if (device_param->is_cuda == true)
          {
            // cuda does not support this query

            vector_width = 1;
          }

          if (device_param->is_hip == true)
          {
            // hip does not support this query

            vector_width = 1;
          }

          #if defined (__APPLE__)
          if (device_param->is_metal == true)
          {
            // Metal does not support this query

            vector_width = 1;
          }
          #endif

          if (device_param->is_opencl == true)
          {
            // For CPU we can ask the runtime
            // For GPUs we want to be more selective and we will use the tuning db

            vector_width = 1;

            if (device_param->opencl_device_type & CL_DEVICE_TYPE_CPU)
            {
              if (hc_clGetDeviceInfo (hashcat_ctx, device_param->opencl_device, CL_DEVICE_NATIVE_VECTOR_WIDTH_INT,  sizeof (vector_width), &vector_width, NULL) == -1)
              {
                device_skip (device_param, "clGetDeviceInfo() failed");

                continue;
              }
            }
          }
        }
      }
      else
      {
        vector_width = (cl_uint) tuningdb_entry->vector_width;
      }
    }
    else
    {
      vector_width = user_options->backend_vector_width;
    }

    // Metal supports vectors up to 4

    if (device_param->is_metal == true && vector_width > 4)
    {
      vector_width = 4;
    }

    // We can't have SIMD in kernels where we have an unknown final password length
    // It also turns out that pure kernels (that have a higher register pressure)
    // actually run faster on scalar GPU (like 1080) without SIMD

    if ((hashconfig->opti_type & OPTI_TYPE_OPTIMIZED_KERNEL) == 0)
    {
      if (device_param->opencl_device_type & CL_DEVICE_TYPE_GPU)
      {
        vector_width = 1;
      }
    }

    if (user_options->attack_mode == ATTACK_MODE_ASSOCIATION)
    {
      // not working in this mode because the GID does not align with password candidate count
      // and if it cracks, it will crack the same hash twice, running into segfaults

      vector_width = 1;
    }

    if (vector_width > 16) vector_width = 16;

    device_param->vector_width = vector_width;

    /**
     * kernel accel and loops tuning db adjustment
     */

    device_param->kernel_accel_min   = hashconfig->kernel_accel_min;
    device_param->kernel_accel_max   = hashconfig->kernel_accel_max;
    device_param->kernel_loops_min   = hashconfig->kernel_loops_min;
    device_param->kernel_loops_max   = hashconfig->kernel_loops_max;
    device_param->kernel_threads_min = hashconfig->kernel_threads_min;
    device_param->kernel_threads_max = hashconfig->kernel_threads_max;

    device_param->kernel_threads_fixed = false;

    tuning_db_entry_t *tuningdb_entry = NULL;

    if (user_options->slow_candidates == true)
    {
      tuningdb_entry = tuning_db_search (hashcat_ctx, device_param->device_name, device_param->device_id, device_param->opencl_device_type, tuningdb_vendor_id, ATTACK_KERN_STRAIGHT, hashconfig->hash_mode);
    }
    else
    {
      tuningdb_entry = tuning_db_search (hashcat_ctx, device_param->device_name, device_param->device_id, device_param->opencl_device_type, tuningdb_vendor_id, user_options_extra->attack_kern, hashconfig->hash_mode);
    }

    // user commandline option override tuning db
    // but both have to stay inside the boundaries of the module

    if (user_options->kernel_accel_chgd == true)
    {
      const u32 _kernel_accel = user_options->kernel_accel;

      // A run on one mode had -n and -T held against that mode's range before the devices came up,
      // see option_table_check_module (). What reaches here outside the range is a benchmark over
      // every mode, where a value applies to the modes that allow it and the speed line shows what
      // each one ran with. The tighter ceiling of a non-bridge mode still holds there, because a
      // bridge counts candidates where every other mode multiplies a multiprocessor load, and the
      // bridge block further down clamps it into what the device has allocated for. A mode that counts
      // candidates in kernel_accel, as the scrypt modes do, raises its own ceiling above that one.

      // The ceiling rises with a -T below kernel_threads_max, because what the buffers hold is the
      // product of the two. accel_product_ceiling () above says why.

      const u32 kernel_accel_flat = MAX (KERNEL_ACCEL_MAX, hashconfig->kernel_accel_max);

      const u32 kernel_accel_ceiling = accel_product_ceiling (hashconfig, user_options, device_param, kernel_accel_flat);

      if ((hashconfig->bridge_type == 0) && (_kernel_accel > kernel_accel_ceiling))
      {
        event_log_error (hashcat_ctx, "Invalid --kernel-accel value specified - must be <= %u for this hash-mode.", kernel_accel_ceiling);

        return -1;
      }

      // Pinned against the same ceiling rather than against kernel_accel_max. The two were the same
      // number before the ceiling could rise, and holding the pin at kernel_accel_max would have let
      // a -n that passed the check above fall through here and be discarded without a word.
      //
      // Pinning it is also what sizes the buffers for it: every device buffer is sized from
      // kernel_accel_max further down, and the memory pass reduces it again where the card is too
      // small for what was asked.

      const u32 kernel_accel_pin_max = MAX (device_param->kernel_accel_max, kernel_accel_ceiling);

      if ((_kernel_accel >= device_param->kernel_accel_min) && (_kernel_accel <= kernel_accel_pin_max))
      {
        device_param->kernel_accel_min = _kernel_accel;
        device_param->kernel_accel_max = _kernel_accel;
      }
    }
    else
    {
      if (tuningdb_entry != NULL)
      {
        const u32 _kernel_accel = tuningdb_entry->kernel_accel;

        if (_kernel_accel == (u32) -1) // native, makes sense if OPTS_TYPE_MP_MULTI_DISABLE is used
        {
          if (device_param->opencl_device_type & CL_DEVICE_TYPE_GPU)
          {
            if (module_ctx->module_extra_tuningdb_block != MODULE_DEFAULT)
            {
              event_log_warning (hashcat_ctx, "ATTENTION! This hash-mode requires manual tuning to achieve full performance.");
              event_log_warning (hashcat_ctx, "The loss of performance can be greater than 100%% without manual tuning.");
              event_log_warning (hashcat_ctx, NULL);
              event_log_warning (hashcat_ctx, "This warning message disappears after a definition for the installed");
              event_log_warning (hashcat_ctx, "compute-device in this computer has been added to either list:");
              event_log_warning (hashcat_ctx, "- src/modules/module_%05d.c", module_hash_mode_resolve (hashconfig->hash_mode));
              event_log_warning (hashcat_ctx, "- hashcat.hctune");
              event_log_warning (hashcat_ctx, NULL);
              event_log_warning (hashcat_ctx, "For instructions on tuning, see src/modules/module_%05d.c", module_hash_mode_resolve (hashconfig->hash_mode));
              event_log_warning (hashcat_ctx, "Also, consider sending a PR to Hashcat Master so that other users can benefit from your work.");
              event_log_warning (hashcat_ctx, NULL);
            }
          }

          device_param->kernel_accel_min = device_param->device_processors;
          device_param->kernel_accel_max = device_param->device_processors;
        }
        else
        {
          if (_kernel_accel)
          {
            if ((_kernel_accel >= device_param->kernel_accel_min) && (_kernel_accel <= device_param->kernel_accel_max))
            {
              device_param->kernel_accel_min = _kernel_accel;
              device_param->kernel_accel_max = _kernel_accel;
            }
          }
        }
      }

    }

    if (user_options->kernel_loops_chgd == true)
    {
      const u32 _kernel_loops = user_options->kernel_loops;

      if ((_kernel_loops >= device_param->kernel_loops_min) && (_kernel_loops <= device_param->kernel_loops_max))
      {
        device_param->kernel_loops_min = _kernel_loops;
        device_param->kernel_loops_max = _kernel_loops;
      }
      else
      {
        // dropping it without a word makes -u look like it worked, which is worse than refusing it

        if (user_options->quiet == false) event_log_warning (hashcat_ctx, "* Device #%u: -u %u ignored, this hash-mode allows %u-%u", device_param->device_id + 1, _kernel_loops, device_param->kernel_loops_min, device_param->kernel_loops_max);
      }
    }
    else
    {
      if (tuningdb_entry != NULL)
      {
        const u32 _kernel_loops = tuningdb_entry->kernel_loops;

        if (_kernel_loops)
        {
          if ((_kernel_loops >= device_param->kernel_loops_min) && (_kernel_loops <= device_param->kernel_loops_max))
          {
            device_param->kernel_loops_min = _kernel_loops;
            device_param->kernel_loops_max = _kernel_loops;
          }
        }
      }
    }

    // there's no thread column in tuning db, stick to commandline if defined

    if (user_options->kernel_threads_chgd == true)
    {
      const u32 _kernel_threads = user_options->kernel_threads;

      if ((_kernel_threads >= device_param->kernel_threads_min) && (_kernel_threads <= device_param->kernel_threads_max))
      {
        device_param->kernel_threads_min = _kernel_threads;
        device_param->kernel_threads_max = _kernel_threads;
      }
    }

    if (user_options->slow_candidates == true)
    {
    }
    else
    {
      // we have some absolute limits for fast hashes (because of limit constant memory), make sure not to overstep

      if (hashconfig->attack_exec == ATTACK_EXEC_INSIDE_KERNEL)
      {
        // The device engine takes the same ceiling once it applies the rules itself: its inner loop is the
        // rule chunk then, and the chunk is staged into the same constant slice, which holds KERNEL_RULES
        // of them and not one more.

        if ((user_options_extra->attack_kern == ATTACK_KERN_STRAIGHT) || ((user_options_extra->attack_kern == ATTACK_KERN_PCFG) && (pcfg_dev_rules (user_options) == 1)))
        {
          device_param->kernel_loops_min = MIN (device_param->kernel_loops_min, KERNEL_RULES);
          device_param->kernel_loops_max = MIN (device_param->kernel_loops_max, KERNEL_RULES);
        }
        else if (user_options_extra->attack_kern == ATTACK_KERN_COMBI)
        {
          device_param->kernel_loops_min = MIN (device_param->kernel_loops_min, KERNEL_COMBS);
          device_param->kernel_loops_max = MIN (device_param->kernel_loops_max, KERNEL_COMBS);
        }
        else if (user_options_extra->attack_kern == ATTACK_KERN_BF)
        {
          device_param->kernel_loops_min = MIN (device_param->kernel_loops_min, KERNEL_BFS);
          device_param->kernel_loops_max = MIN (device_param->kernel_loops_max, KERNEL_BFS);
        }
        else if (user_options_extra->attack_kern == ATTACK_KERN_PCFG)
        {
          // The device engine walks a base word's whole cell in one launch, and the kernel takes that
          // bound from the cell it was handed rather than from the loop count, so there is no axis
          // here to search. Pinning it keeps autotune from probing one: a search over a value the
          // launch never reads is fitting timer noise, and it answered a different number each run.

          device_param->kernel_loops_min = 1;
          device_param->kernel_loops_max = 1;
        }
      }
    }

    device_param->kernel_loops_min_sav = device_param->kernel_loops_min;
    device_param->kernel_loops_max_sav = device_param->kernel_loops_max;

    /**
     * device properties
     */

    //const u32 device_processors = device_param->device_processors;

    /**
     * device threads
     */

    if (hashconfig->opts_type & OPTS_TYPE_MAXIMUM_THREADS)
    {
      // default for all, because the else branch is doing the same (nothing), but is actually used as a way to
      // disable the default native thread configuration for HIP
      // this can have negative performance if not tested on multiple different gpu architectures
    }
    else if (hashconfig->opts_type & OPTS_TYPE_NATIVE_THREADS)
    {
      u32 native_threads = 0;

      if (device_param->opencl_device_type & CL_DEVICE_TYPE_CPU)
      {
        native_threads = 1;
      }
      else if (device_param->opencl_device_type & CL_DEVICE_TYPE_GPU)
      {
        native_threads = device_param->device_preferred_wgs_multiple;
      }
      else
      {
        // abort?
      }

      if ((native_threads >= device_param->kernel_threads_min) && (native_threads <= device_param->kernel_threads_max))
      {
        device_param->kernel_threads_min = native_threads;
        device_param->kernel_threads_max = native_threads;
      }
      else
      {
        // abort?
      }
    }
    else
    {
      // v7 test, needs some larger test, but I think we will need to stick to this

      if (device_param->is_cuda == true)
      {
        // we will find this after loading the kernel with suppport of runtime api
      }
      else if (device_param->is_hip == true)
      {
        // we will find this after loading the kernel with suppport of runtime api
      }
      else if (device_param->is_opencl == true)
      {
        // we will find this after loading the kernel with suppport of runtime api
      }
      else if (device_param->is_metal == true)
      {
        // we will find this after loading the kernel with suppport of runtime api
      }
    }

    // this seems to work always

    if (device_param->opencl_device_type & CL_DEVICE_TYPE_CPU)
    {
      u32 native_threads = 1;

      if ((native_threads >= device_param->kernel_threads_min) && (native_threads <= device_param->kernel_threads_max))
      {
        device_param->kernel_threads_min = native_threads;
        device_param->kernel_threads_max = native_threads;
      }
    }

    #if defined (__APPLE__)
    if (device_param->is_metal == true)
    {
      // set some limits with Metal

      device_param->kernel_threads_max = MIN (device_param->kernel_threads_max, 64);
      device_param->kernel_threads_min = MIN (device_param->kernel_threads_min, device_param->kernel_threads_max);

      device_param->kernel_loops_max = MIN (device_param->kernel_loops_max, 1024);  // autotune go over ...
      device_param->kernel_loops_min = MIN (device_param->kernel_loops_min, device_param->kernel_loops_max);

      device_param->overtune_unfriendly = true;
    }
    #endif

    // A bridge advertises the most candidates it can be handed in one launch. Derive the accel
    // from it instead of assigning it straight in: kernel_power is hardware_power * kernel_accel,
    // so the division is what makes the launch come out at the advertised count rather than
    // hardware_power times too many. Getting that wrong also oversizes every device buffer, since
    // they are all sized from kernel_accel_max.
    //
    // This has to run after the thread count is settled, because hardware_power depends on it.
    // Rounding up keeps the buffers at least as large as the launch, and the floor of 1 covers the
    // case where the device's granularity is coarser than what the bridge takes.

    if (hashconfig->bridge_type)
    {
      const u32 workitem_count = bridge_workitem_count (hashcat_ctx, device_param->bridge_link_device);

      // bridges_init_late () brings the bridge up for this hash mode before the session starts, so a
      // mode that wants one and has none is a fault rather than a case to carry on from. Deriving an
      // accel from a count of zero would run the mode against no bridge at all.

      if (workitem_count == 0)
      {
        event_log_error (hashcat_ctx, "* Device #%u: Hash-mode %u needs a bridge and none is loaded.", device_id + 1, hashconfig->hash_mode);

        return -1;
      }

      const u32 hardware_power = bridge_active (hashcat_ctx, device_param->bridge_link_device) ? bridge_workitem_multiple (hashcat_ctx, device_param->bridge_link_device)
                               : ((hashconfig->opts_type & OPTS_TYPE_MP_MULTI_DISABLE)     ? 1 : device_param->device_processors)
                               * ((hashconfig->opts_type & OPTS_TYPE_THREAD_MULTI_DISABLE) ? 1 : device_param->kernel_threads_max);

      const u32 _kernel_accel = MAX (CEILDIV (workitem_count, hardware_power), 1);

      // The advertised count is the MOST this bridge can take in one launch, not the size it wants.
      // Which size it wants is a real decision with a measurable optimum, and autotune is what finds
      // optima, so it gets a range to search rather than the single pinned point it used to be handed.
      //
      // That is what retires the hand-picked per-bridge accel constants: they only had to be right
      // when nothing was going to reconsider them. Now they only have to be a safe ceiling.
      //
      // The floor is ONE, and that is the whole of the change. hardware_power is the unit's own wave
      // width, so kernel_power is a whole number of waves for every accel there is and nothing has to
      // be snapped to keep it that way. kernel_accel counts waves, exactly as it counts multiprocessor
      // loads on an ordinary device, and -n means the same thing on both.

      device_param->kernel_accel_min = 1;
      device_param->kernel_accel_max = MAX (_kernel_accel, device_param->kernel_accel_min);

      // An explicit -n has to be re-applied here. The override further up is clamped against the
      // MODULE's accel bounds, and this block then overwrites the result, so on a bridge -n was
      // being accepted and then silently discarded.
      //
      // It is clamped into the bridge's own range rather than rejected when it falls outside.
      // get_workitem_count is not advice: it is the size the bridge has already allocated its
      // per-candidate buffers for, so a larger launch writes past the end of them. Bridges that
      // size those buffers against free host memory report a smaller count on a loaded machine,
      // which is exactly when an unclamped -n would corrupt memory rather than just run slowly.
      //
      // No snapping. Every accel is a whole number of waves now, so there is nothing to round off and
      // -n is used as given.

      if (user_options->kernel_accel_chgd == true)
      {
        const u32 accel_use = MIN (MAX (user_options->kernel_accel, device_param->kernel_accel_min), device_param->kernel_accel_max);

        device_param->kernel_accel_min = accel_use;
        device_param->kernel_accel_max = accel_use;
      }
    }

    // re-using context/command-queue, there is no need to re-initialize them

    /**
     * the queue this device's launches go on, and the events that time them
     */

    const char *queue_create_failed = hc_dev_queue_create (hashcat_ctx, device_param);

    if (queue_create_failed != NULL)
    {
      device_skip (device_param, queue_create_failed);

      continue;
    }

    /**
     * create input buffers on device : calculate size of fixed memory buffers
     */

    // These two are indexed by password position, and only the mask-driven attacks create them at
    // all, a few hundred lines below. A straight wordlist run allocates neither, so sizing them for
    // that case reserved 64 MiB per device against something that is never made.
    //
    // The markov half is sized by mask_ctx->sp_pw_max_used, which is the same bound the host
    // allocation and sp_setup_tbl () use. The mode's pw_max would not do: mask_ctx_update_loop ()
    // skips a mask longer than pw_max, but that check runs before two steps that grow the position
    // count past it:
    //
    //   mp_css_utf16le_expand() / mp_css_utf16be_expand()   doubles css_cnt   (src/mpsp.c)
    //   mp_css_append_salt()                                adds salt_len     (src/mpsp.c)
    //
    // sp_pw_max_used allows for both, and it is settled in mask_ctx_init () which runs well before
    // this, whereas hashconfig->pw_max is reassigned per mask in mask_ctx_update_loop () and so is
    // not a fixed quantity to size against in the first place.
    //
    // The root half stays at SP_PW_MAX. It is 256 entries against 65536, and sp_tbl_to_css () fills
    // all of it whatever the mask reaches.
    //
    // Two cases leave the position count at zero: a mask queue that spells no position at all, which
    // is what -a 1 arrives as, and an attack_kern that wants the buffers while the mask processor is
    // not what produces its candidates, which is -a 8 under a pcfg feed. Neither reads the buffer,
    // and a zero byte allocation is not a thing to ask a device for, so both keep the placeholder.

    const bool css_in_use = (user_options_extra->attack_kern != ATTACK_KERN_STRAIGHT) ? true : false;

    const u32 markov_css_cnt = (mask_ctx->enabled == true) ? mask_ctx->sp_pw_max_used * CHARSIZ : 0;

    u64 size_root_css   = (css_in_use == true) ? SP_PW_MAX * sizeof (cs_t) : 4;
    u64 size_markov_css = ((css_in_use == true) && (markov_css_cnt > 0)) ? markov_css_cnt * sizeof (cs_t) : 4;

    device_param->size_root_css   = size_root_css;
    device_param->size_markov_css = size_markov_css;

    u64 size_results = sizeof (u32);

    device_param->size_results = size_results;

    u32 aligned_rules_cnt = MAX (MAX (straight_ctx->kernel_rules_cnt, device_param->kernel_loops_min), KERNEL_RULES);

    u64 size_rules     = (u64) aligned_rules_cnt * sizeof (kernel_rule_t);
    u64 size_rules_src = (u64) straight_ctx->kernel_rules_cnt * sizeof (kernel_rule_t);  // size of source rules buffer can be less than aligned_rules_cnt
    u64 size_rules_c   = (u64) KERNEL_RULES      * sizeof (kernel_rule_t);

    device_param->size_rules    = size_rules;
    device_param->size_rules_c  = size_rules_c;

    u64 size_plains  = (u64) hashes->digests_cnt * sizeof (plain_t);
    u64 size_salts   = (u64) hashes->salts_cnt   * sizeof (salt_t);
    u64 size_esalts  = (u64) hashes->digests_cnt * hashconfig->esalt_size;
    u64 size_shown   = (u64) hashes->digests_cnt * sizeof (u32);
    u64 size_digests = (u64) hashes->digests_cnt * (u64) hashconfig->dgst_size;

    device_param->size_plains   = size_plains;
    device_param->size_digests  = size_digests;
    device_param->size_shown    = size_shown;
    device_param->size_salts    = size_salts;
    device_param->size_esalts   = size_esalts;

    u64 size_combs          = KERNEL_COMBS * sizeof (pw_t);
    u64 size_bfs            = KERNEL_BFS   * sizeof (bf_t);
    u64 size_tm             = 32           * sizeof (bs_word_t);
    u64 size_kernel_params  = 1            * sizeof (kernel_param_t);

    // -a 12 hands the hashing kernel four amplifier pieces per item instead of one, so the copy the
    // launch reads from is four times as large. The buffer the mask processor writes into keeps its
    // size, because -a 12 fills its copy from the host and never runs that kernel.

    u64 size_combs_c = size_combs;

    if (user_options->attack_mode == ATTACK_MODE_HYBRID) size_combs_c = size_combs * COMBS_PIECE_CNT;

    device_param->size_bfs           = size_bfs;
    device_param->size_combs         = size_combs;
    device_param->size_combs_c       = size_combs_c;
    device_param->size_tm            = size_tm;
    device_param->size_kernel_params = size_kernel_params;

    u64 size_st_digests = 1 * hashconfig->dgst_size;
    u64 size_st_salts   = 1 * sizeof (salt_t);
    u64 size_st_esalts  = 1 * hashconfig->esalt_size;

    device_param->size_st_digests = size_st_digests;
    device_param->size_st_salts   = size_st_salts;
    device_param->size_st_esalts  = size_st_esalts;

    // A module that fits its own buffer to the device memory has to know what is already spoken for,
    // or both sizings claim the same memory and the fixed total below goes past the card. size_sweep
    // is left out rather than moved up, because it is a few bytes per salt and it is sized where the
    // hashlist buffers are.

    device_param->size_fixed
      = (bitmap_ctx->bitmap_size * 8)
      + size_plains
      + size_digests
      + size_shown
      + size_salts
      + size_results
      + size_st_digests
      + size_st_salts
      + size_st_esalts
      + size_esalts
      + size_markov_css
      + size_root_css
      + size_rules
      + size_rules_c
      + size_tm
      + size_kernel_params;

    // extra buffer

    u64 size_extra_buffer1 = 4096;
    u64 size_extra_buffer2 = 4096;
    u64 size_extra_buffer3 = 4096;
    u64 size_extra_buffer4 = 4096;

    if (module_ctx->module_extra_buffer_size != MODULE_DEFAULT)
    {
      // The split below hands the work items four ways and gives the remainder to the first chunks, so
      // a remainder makes those chunks larger than four equal ones. A module sizes its total against
      // four equal chunks - it can do nothing else, since it cannot see the split - so any remainder
      // pushes the largest chunk past the limit the module was budgeting for.
      //
      // It only shows when the largest allocation is close to a quarter of the budget. -m 8900 through
      // Apple OpenCL asked for 4096 MiB in a chunk against a 4092 MiB limit and was refused, with three
      // hundred megabytes still free on the card: 62 work items split 15/15/15/15 with 2 left over, and
      // the two chunks that took one each grew by 256 MiB.
      //
      // Take the work item count down to a multiple of four so the split is exact and every chunk is
      // the size the module sized it for. It costs at most three work items.
      //
      // Only do so when the remainder would push the largest chunk past one allocation. CUDA and HIP
      // allow an allocation as large as the card, so there the remainder never does, and rounding down
      // only gave up work items. LUKS2 keeps 1 GiB of Argon2 memory per work item, so on a 24 GB card
      // it ran 20 instead of 22, and 9 percent slower.

      {
        const u64 mp_multi = (hashconfig->opts_type & OPTS_TYPE_MP_MULTI_DISABLE) ? 1 : device_param->device_processors;

        const u64 kernel_power_pre = mp_multi * device_param->kernel_accel_max;

        const u64 extra_buffer_size_pre = module_ctx->module_extra_buffer_size (hashconfig, user_options, user_options_extra, hashes, device_param);

        const u64 chunk_max_pre = CEILDIV (kernel_power_pre, 4) * (extra_buffer_size_pre / MAX (kernel_power_pre, 1));

        // Below four work items the split gives each chunk one and there is nothing to balance, so
        // leave those alone. The minimum comes down with the maximum when a tuning database entry
        // pinned the two together, which is the usual case for the modes that use extra buffers.

        if (chunk_max_pre > device_param->device_maxmem_alloc)
        {
          while ((device_param->kernel_accel_max > 1)
              && ((mp_multi * device_param->kernel_accel_max) >= 4)
              && (((mp_multi * device_param->kernel_accel_max) % 4) != 0))
          {
            device_param->kernel_accel_max--;
          }
        }

        if (device_param->kernel_accel_min > device_param->kernel_accel_max)
        {
          device_param->kernel_accel_min = device_param->kernel_accel_max;
        }
      }

      const u64 extra_buffer_size = module_ctx->module_extra_buffer_size (hashconfig, user_options, user_options_extra, hashes, device_param);

      if (extra_buffer_size == (u64) -1)
      {
        event_log_error (hashcat_ctx, "Invalid extra buffer size.");

        backend_extra_size_warning++;

        device_param->skipped_warning = true;
        continue;
      }

      device_param->extra_buffer_size = extra_buffer_size;

      /**
       * We use a "4-buffer" strategy for certain hash types (like scrypt)
       * that require large scratch buffers per work-item.
       *
       * The kernel assigns each work-item to one of 4 sub-buffers using:
       *   buffer index = workitem_id % 4
       *
       * This means that each of the 4 sub-buffers must be large enough to hold
       * all work-items that map to it. However, the total number of work-items
       * is not always a multiple of 4. If we naively split the total buffer size
       * evenly into 4 parts, the last chunk may be too small and cause buffer
       * overflows for configurations where work-items spill into a partially sized chunk.
       *
       * Previous versions worked around this by over-allocating a full extra buffer,
       * but this wasted gpu memory for large hashes like scrypt with high N.
       *
       * This improved logic computes the exact number of work-items assigned to
       * each of the 4 chunks and sizes each chunk precisely:
       *
       * - The first 'leftover' chunks get one extra work-item to cover any remainder.
       * - This guarantees each chunk is large enough for its assigned work-items.
       */

      const u64 kernel_power_max = ((hashconfig->opts_type & OPTS_TYPE_MP_MULTI_DISABLE) ? 1 : device_param->device_processors) * device_param->kernel_accel_max;

      const u64 extra_buffer_size_threads = extra_buffer_size / kernel_power_max;

      const u64 workitems_per_chunk = kernel_power_max / 4;

      const u64 base_chunk_size = workitems_per_chunk * extra_buffer_size_threads;

      size_extra_buffer1 += base_chunk_size;
      size_extra_buffer2 += base_chunk_size;
      size_extra_buffer3 += base_chunk_size;
      size_extra_buffer4 += base_chunk_size;

      const u64 leftover = kernel_power_max % 4;

      switch (leftover)
      {
        case 3: size_extra_buffer3 += extra_buffer_size_threads; // fall-through
        case 2: size_extra_buffer2 += extra_buffer_size_threads; // fall-through
        case 1: size_extra_buffer1 += extra_buffer_size_threads; // fall-through
        case 0: break;
      }
    }

    // kern type

    u32 kern_type = hashconfig->kern_type;

    if (module_ctx->module_kern_type_dynamic != MODULE_DEFAULT)
    {
      if (user_options->benchmark == true)
      {
      }
      else
      {
        void        *digests_buf    = hashes->digests_buf;
        salt_t      *salts_buf      = hashes->salts_buf;
        void        *esalts_buf     = hashes->esalts_buf;
        void        *hook_salts_buf = hashes->hook_salts_buf;
        hashinfo_t **hash_info      = hashes->hash_info;

        hashinfo_t *hash_info_ptr = NULL;

        if (hash_info) hash_info_ptr = hash_info[0];

        kern_type = (u32) module_ctx->module_kern_type_dynamic (hashconfig, digests_buf, salts_buf, esalts_buf, hook_salts_buf, hash_info_ptr);
      }
    }

    if ((int) kern_type == -1)
    {
      event_log_error (hashcat_ctx, "Invalid hash-mode selected: -1");

      return -1;
    }

    // built options

    char build_options_buf[4096];

    const size_t build_options_sz = sizeof (build_options_buf);

    size_t build_options_len = 0;

    build_options_append (build_options_buf, build_options_sz, &build_options_len, "-D KERNEL_STATIC ");

    if (force_no_inline_enabled () == true)
    {
      build_options_append (build_options_buf, build_options_sz, &build_options_len, "-D FORCE_NO_INLINE ");
    }

    // How many words the device engine's kernel gives a candidate. The right value is a property of the
    // ruleset, not of the code: it decides which structures get a device suffix and it sizes the
    // largest thing a thread carries, and those two pull opposite ways. The feed settles it in
    // global_dev_init (), which runs from generic_ctx_init () and therefore before this.
    //
    // Out here rather than in the branch below, which is the OpenCL one: CUDA and HIP take their
    // include path through the options array instead and would never have seen it.

    if (user_options_extra->attack_kern == ATTACK_KERN_PCFG)
    {
      build_options_append (build_options_buf, build_options_sz, &build_options_len, "-D PCFG_DEV_MAXWORD=%u ", hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE].dev_maxword);
      build_options_append (build_options_buf, build_options_sz, &build_options_len, "-D PCFG_DEV_VARLEN=%u ",  hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE].dev_varlen);

      // A device that cannot hold the pool is one device out of the run, the way a device that cannot
      // hold its launch buffers is. Refusing the session here would take down with it the devices that
      // can hold it, and the aggregate check at the end of this function is what decides whether
      // nothing came up at all.

      if (pcfg_pool_split (hashcat_ctx, device_param, hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE].dev_pool_size) == -1)
      {
        device_param->skipped_warning = true;

        backend_memory_hit_warnings++;

        continue;
      }

      build_options_append (build_options_buf, build_options_sz, &build_options_len, "-D PCFG_POOL_SPLIT=%u ",  (device_param->pcfg_pool_parts > 1) ? 1 : 0);
      build_options_append (build_options_buf, build_options_sz, &build_options_len, "-D PCFG_DEV_OMEN=%u ",    hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE].global_ctx.dev_omen ? 1 : 0);
      build_options_append (build_options_buf, build_options_sz, &build_options_len, "-D PCFG_DEV_RULES=%u ",   pcfg_dev_rules (hashcat_ctx->user_options));

      // A mode that wants its candidate upper or lower cased has that done on the host for every other
      // attack, on the word a producer hands over. Here that word is only the base word and the rest is
      // built on the device, so the engine has to do it too. -m 130 and -m 131 share a kernel file and
      // differ only in this, which is why it also goes into the cache key below.

      build_options_append (build_options_buf, build_options_sz, &build_options_len, "-D PCFG_PT_CASE=%u ", pcfg_pt_case (hashconfig));

      build_options_append (build_options_buf, build_options_sz, &build_options_len, "-D PCFG_OMEN_TOPREG=%u ", pcfg_omen_topreg (device_param));

      if (getenv ("PCFG_BUILD_TRACE") != NULL)
      {
        const char *l2_source_name[] = { "unknown", "runtime", "alias" };

        fprintf (stderr, "pcfg build: maxword=%u varlen=%u topreg=%u l2=%" PRIu64 " KiB source=%s units=%u\n",
          hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE].dev_maxword,
          hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE].dev_varlen,
          pcfg_omen_topreg (device_param),
          device_param->device_l2_cache_size / 1024,
          l2_source_name[device_param->device_l2_cache_source],
          device_param->device_processors);
      }
    }

    #if defined (DEBUG) && (DEBUG >= 1)
    // only HIP and OpenCL have '-g'
    if (device_param->is_hip == true || device_param->is_opencl == true)
    {
      build_options_append (build_options_buf, build_options_sz, &build_options_len, "-g ");
    }
    #endif

    if ((device_param->is_cuda == true) || (device_param->is_hip == true))
    {
      // using a path with a space will break nvrtc_make_options_array_from_string()
      // we add it to options array in a clean way later
    }
    else
    {
      #if defined (_WIN)
      // See NVRTC comment above: cpath_real cannot be used as -D INCLUDE_PATH on
      // _WIN because UNC paths produce a leading // that is treated as a C++ comment.
      // Pass shared_dir as an explicit -I search path instead.
      const char *win_opencl_include_fmt = (strchr (folder_config->shared_dir, ' ') != NULL) ? "-I \"%s\" " : "-I %s ";

      build_options_append (build_options_buf, build_options_sz, &build_options_len, win_opencl_include_fmt, folder_config->shared_dir);
      build_options_append (build_options_buf, build_options_sz, &build_options_len, "-D INCLUDE_PATH=%s ", "OpenCL");
      #elif defined (__CYGWIN__) || defined (__MSYS__)
      // workaround for AMD
      if (device_param->opencl_platform_vendor_id == VENDOR_ID_AMD && device_param->opencl_device_vendor_id == VENDOR_ID_AMD)
      {
        build_options_append (build_options_buf, build_options_sz, &build_options_len, "-I . ");
      }

      // when built with cygwin or msys, cpath_real doesn't work
      build_options_append (build_options_buf, build_options_sz, &build_options_len, "-D INCLUDE_PATH=%s ", "OpenCL");
      #else
      const char *build_options_include_fmt = (strchr (folder_config->cpath_real, ' ') != NULL) ? "-D INCLUDE_PATH=\"%s\" " : "-D INCLUDE_PATH=%s ";

      build_options_append (build_options_buf, build_options_sz, &build_options_len, build_options_include_fmt, folder_config->cpath_real);
      #endif

      build_options_append (build_options_buf, build_options_sz, &build_options_len, "-D XM2S(x)=#x ");
      build_options_append (build_options_buf, build_options_sz, &build_options_len, "-D M2S(x)=XM2S(x) ");
      build_options_append (build_options_buf, build_options_sz, &build_options_len, "-D MAX_THREADS_PER_BLOCK=%d ", (user_options->kernel_threads_chgd == true) ? user_options->kernel_threads : device_param->kernel_threads_max);

      #if defined (__APPLE__)
      if (is_apple_silicon () == true)
      {
        build_options_append (build_options_buf, build_options_sz, &build_options_len, "-D IS_APPLE_SILICON ");
      }
      #endif
    }

    /* currently disabled, hangs NEO drivers since 20.09.
       was required for NEO driver 20.08 to workaround the same issue!
       we go with the latest version
       v7 re-enabled
      */

    if (device_param->is_opencl == true)
    {
      if (device_param->use_opencl12 == true)
      {
        build_options_append (build_options_buf, build_options_sz, &build_options_len, "-cl-std=CL1.2 ");
      }
      else if (device_param->use_opencl20 == true)
      {
        build_options_append (build_options_buf, build_options_sz, &build_options_len, "-cl-std=CL2.0 ");
      }
      else if (device_param->use_opencl30 == true)
      {
        build_options_append (build_options_buf, build_options_sz, &build_options_len, "-cl-std=CL3.0 ");
      }
    }

    // we don't have sm_* on vendors not NV but it doesn't matter

    #if defined (DEBUG)
    build_options_append (build_options_buf, build_options_sz, &build_options_len, "-D LOCAL_MEM_TYPE=%d -D VENDOR_ID=%u -D DEVICE_VENDOR_ID=%u -D CUDA_ARCH=%u -D HAS_ADD=%u -D HAS_ADDC=%u -D HAS_SUB=%u -D HAS_SUBC=%u -D HAS_VADD=%u -D HAS_VADDC=%u -D HAS_VADD_CO=%u -D HAS_VADDC_CO=%u -D HAS_VSUB=%u -D HAS_VSUBB=%u -D HAS_VSUB_CO=%u -D HAS_VSUBB_CO=%u -D HAS_VPERM=%u -D HAS_VADD3=%u -D HAS_VBFE=%u -D HAS_BFE=%u -D HAS_LOP3=%u -D HAS_SHFW=%u -D VECT_SIZE=%d -D DEVICE_TYPE=%u -D DGST_R0=%u -D DGST_R1=%u -D DGST_R2=%u -D DGST_R3=%u -D DGST_ELEM=%u -D KERN_TYPE=%u -D ATTACK_EXEC=%u -D ATTACK_KERN=%u -D ATTACK_MODE=%u -D COMBS_MIDDLE=%u ", device_param->device_local_mem_type, device_param->opencl_platform_vendor_id, device_param->opencl_device_vendor_id, (device_param->sm_major * 100) + (device_param->sm_minor * 10), device_param->has_add, device_param->has_addc, device_param->has_sub, device_param->has_subc, device_param->has_vadd, device_param->has_vaddc, device_param->has_vadd_co, device_param->has_vaddc_co, device_param->has_vsub, device_param->has_vsubb, device_param->has_vsub_co, device_param->has_vsubb_co, device_param->has_vperm, device_param->has_vadd3, device_param->has_vbfe, device_param->has_bfe, device_param->has_lop3, device_param->has_shfw, device_param->vector_width, (u32) device_param->opencl_device_type, hashconfig->dgst_pos0, hashconfig->dgst_pos1, hashconfig->dgst_pos2, hashconfig->dgst_pos3, hashconfig->dgst_size / 4, kern_type, hashconfig->attack_exec, user_options_extra->attack_kern, user_options->attack_mode, (hashcat_ctx->mask_ctx->needs_middle == true) ? 1 : 0);
    #else
    build_options_append (build_options_buf, build_options_sz, &build_options_len, "-D LOCAL_MEM_TYPE=%d -D VENDOR_ID=%u -D DEVICE_VENDOR_ID=%u -D CUDA_ARCH=%u -D HAS_ADD=%u -D HAS_ADDC=%u -D HAS_SUB=%u -D HAS_SUBC=%u -D HAS_VADD=%u -D HAS_VADDC=%u -D HAS_VADD_CO=%u -D HAS_VADDC_CO=%u -D HAS_VSUB=%u -D HAS_VSUBB=%u -D HAS_VSUB_CO=%u -D HAS_VSUBB_CO=%u -D HAS_VPERM=%u -D HAS_VADD3=%u -D HAS_VBFE=%u -D HAS_BFE=%u -D HAS_LOP3=%u -D HAS_SHFW=%u -D VECT_SIZE=%d -D DEVICE_TYPE=%u -D DGST_R0=%u -D DGST_R1=%u -D DGST_R2=%u -D DGST_R3=%u -D DGST_ELEM=%u -D KERN_TYPE=%u -D ATTACK_EXEC=%u -D ATTACK_KERN=%u -D ATTACK_MODE=%u -D COMBS_MIDDLE=%u -w ", device_param->device_local_mem_type, device_param->opencl_platform_vendor_id, device_param->opencl_device_vendor_id, (device_param->sm_major * 100) + (device_param->sm_minor * 10), device_param->has_add, device_param->has_addc, device_param->has_sub, device_param->has_subc, device_param->has_vadd, device_param->has_vaddc, device_param->has_vadd_co, device_param->has_vaddc_co, device_param->has_vsub, device_param->has_vsubb, device_param->has_vsub_co, device_param->has_vsubb_co, device_param->has_vperm, device_param->has_vadd3, device_param->has_vbfe, device_param->has_bfe, device_param->has_lop3, device_param->has_shfw, device_param->vector_width, (u32) device_param->opencl_device_type, hashconfig->dgst_pos0, hashconfig->dgst_pos1, hashconfig->dgst_pos2, hashconfig->dgst_pos3, hashconfig->dgst_size / 4, kern_type, hashconfig->attack_exec, user_options_extra->attack_kern, user_options->attack_mode, (hashcat_ctx->mask_ctx->needs_middle == true) ? 1 : 0);
    #endif

    if (build_options_len >= build_options_sz)
    {
      event_log_error (hashcat_ctx, "* Device #%u: The kernel build options do not fit into %u bytes. Install hashcat to a shorter path.", device_id + 1, (u32) build_options_sz);

      return -1;
    }

    build_options_buf[build_options_len] = 0;

    /*
    if (device_param->opencl_device_type & CL_DEVICE_TYPE_CPU)
    {
      if (device_param->opencl_platform_vendor_id == VENDOR_ID_INTEL_SDK)
      {
        strncat (build_options_buf, " -cl-opt-disable", 16);
      }
    }
    */

    #if defined (DEBUG)
    if (user_options->quiet == false) event_log_warning (hashcat_ctx, "* Device #%u: build_options '%s'", device_id + 1, build_options_buf);
    #endif

    /**
     * device_name_chksum_amp_mp
     */

    char device_name_chksum_amp_mp[HCBUFSIZ_TINY] = { 0 };

    // The amplifier, the markov and the shared kernel are all named after themselves in the cache file
    // name, so one key serves all three, and none of them is a per hash-mode kernel. The shared digest
    // therefore covers every source they are built from.
    //
    // A DEBUG build compiles these CUDA kernels with nvrtc line info and a different program name, from
    // the same sources as a release build. The "-debug" marker keeps their cache entries apart.

    const size_t dnclen_amp_mp = snprintf (device_name_chksum_amp_mp, HCBUFSIZ_TINY, "%u-%016" PRIx64 "-%d-%d-%s-%u-%u-%s-%d-%d-%d-%d-%u-%s-%s-%s-%u-%u"
      #if defined (DEBUG)
      "-debug"
      #endif
      ,
      backend_ctx->kernel_build_id,
      backend_ctx->kernel_shared_chksum,
      backend_ctx->cuda_driver_version,
      backend_ctx->hip_runtimeVersion,
      (backend_ctx->metal_runtimeVersionStr != NULL) ? backend_ctx->metal_runtimeVersionStr : "",
      device_param->sm_major,
      device_param->sm_minor,
      (device_param->is_hip == true) ? device_param->gcnArchName : "",
      device_param->is_metal,
      device_param->metal_version,
      device_param->use_metal4,
      device_param->is_opencl,
      device_param->opencl_platform_vendor_id,
      device_param->device_name,
      device_param->opencl_device_version,
      device_param->opencl_driver_version,
      (user_options->kernel_threads_chgd == true) ? user_options->kernel_threads : device_param->kernel_threads_max,
      get_current_arch());

    const u64 chksum_amp_mp = paw64 (device_name_chksum_amp_mp, dnclen_amp_mp, 0);

    snprintf (device_name_chksum_amp_mp, HCBUFSIZ_TINY, "%016" PRIx64, chksum_amp_mp);

    // The same eight hex digits, written again rather than copied across. A copy is a "%s" out of a
    // HCBUFSIZ_TINY buffer into a 16 byte one, and the compiler has to assume the whole 4096 bytes
    // could be live even though the line above just wrote eight digits into it.

    snprintf (device_param->opencl_chksum_amp_mp, sizeof (device_param->opencl_chksum_amp_mp), "%016" PRIx64, chksum_amp_mp);

    /**
     * kernel cache
     */

    bool cache_disable = false;

    // Seems to be completely broken on Apple + (Intel?) CPU
    // To reproduce set cache_disable to false and run benchmark -b

    if (device_param->opencl_platform_vendor_id == VENDOR_ID_APPLE)
    {
      if (device_param->opencl_device_type & CL_DEVICE_TYPE_CPU)
      {
        cache_disable = true;
      }
    }

    // A module can only speak for its own kernel. The shared, mp and amp kernels are built from the
    // general build options and their cache names carry no module input, so every other hash mode on
    // this device writes and reads the same three binaries. Letting one module's flag throw those
    // away rebuilds them on every start, and shared.cl carries inc_common.cl, which is the expensive
    // half of a cold build. The device decision above is a property of the device and stays.

    bool cache_disable_main = cache_disable;

    if (module_ctx->module_jit_cache_disable != MODULE_DEFAULT)
    {
      if (module_ctx->module_jit_cache_disable (hashconfig, user_options, user_options_extra, hashes, device_param) == true)
      {
        cache_disable_main = true;
      }
    }

    #if defined (DEBUG)
    // https://github.com/hashcat/hashcat/issues/2750
    cache_disable      = true;
    cache_disable_main = true;
    #endif

    /**
     * shared kernel with no hashconfig dependencies
     */

    {
      /**
       * kernel shared source filename
       */

      char source_file[KERNEL_PATH_SZ] = { 0 };

      generate_source_kernel_shared_filename (folder_config->shared_dir, source_file);

      if (kernel_path_fits (hashcat_ctx, source_file) == false) return -1;

      if (hc_path_read (source_file) == false)
      {
        event_log_error (hashcat_ctx, "%s: %s", source_file, strerror (errno));

        return -1;
      }

      /**
       * kernel shared cached filename
       */

      char cached_file[KERNEL_PATH_SZ] = { 0 };

      generate_cached_kernel_shared_filename (folder_config->cache_dir, device_name_chksum_amp_mp, cached_file, device_param->is_metal);

      if (kernel_path_fits (hashcat_ctx, cached_file) == false) return -1;

      device_param->opencl_program[HC_DEV_PROGRAM_SHARED] = opencl_program_borrow (hashcat_ctx, device_param, backend_devices_idx, HC_DEV_PROGRAM_SHARED);

      const bool rc_load_kernel = (device_param->opencl_program[HC_DEV_PROGRAM_SHARED] != NULL) ? true : load_kernel (hashcat_ctx, device_param, "shared_kernel", source_file, cached_file, build_options_buf, cache_disable, HC_DEV_PROGRAM_SHARED);

      if (rc_load_kernel == false)
      {
        event_log_error (hashcat_ctx, "* Device #%u: Kernel %s build failed.", device_param->device_id + 1, source_file);

        return -1;
      }

      const int rc = backend_session_setup_kernel_shared (hashcat_ctx, device_param);

      if (rc == -2)
      {
        backend_kernel_create_warnings++;

        continue;
      }

      if (rc == -1) return -1;

    }

    /**
     * salt sweep
     */

    // Whether this device tests many salts of the list in one launch. It is settled before the build
    // options are asked for, and module_jit_build_options () reads it from here, so the kernel a module
    // builds and the loop that launches it follow the same answer.

    device_param->salt_sweep = salt_sweep_wanted (hashcat_ctx, device_param);

    // A device that runs the sweep gets the list of its live salts, one position per salt. With
    // the sweep off the buffer stays a dummy.

    u64 size_sweep = 4096;

    if (device_param->salt_sweep == true)
    {
      size_sweep = MAX (size_sweep, (u64) hashes->salts_cnt * sizeof (u32));

      device_param->sweep_buf_host = (u32 *) hcmalloc (size_sweep);
    }

    /**
     * main kernel
     */

    {
      // A hash recipe adds a few kB of options, see recipe_jit_build_options (). snprintf () returns
      // the length it wanted, so each append gets the room that is actually left, and a set of
      // options that does not fit is refused below instead of building a kernel from part of it.

      char build_options_module_buf[16384];

      const size_t build_options_module_sz = sizeof (build_options_module_buf);

      int build_options_module_len = 0;

      #define BUILD_OPTIONS_MODULE_ROOM (((size_t) build_options_module_len < build_options_module_sz) ? (build_options_module_sz - (size_t) build_options_module_len) : 0)
      #define BUILD_OPTIONS_MODULE_POS  (build_options_module_buf + MIN ((size_t) build_options_module_len, build_options_module_sz - 1))

      build_options_module_len += snprintf (BUILD_OPTIONS_MODULE_POS, BUILD_OPTIONS_MODULE_ROOM, "%s ", build_options_buf);

      if (module_ctx->module_jit_build_options != MODULE_DEFAULT)
      {
        char *jit_build_options = module_ctx->module_jit_build_options (hashconfig, user_options, user_options_extra, hashes, device_param);

        if (jit_build_options != NULL)
        {
          build_options_module_len += snprintf (BUILD_OPTIONS_MODULE_POS, BUILD_OPTIONS_MODULE_ROOM, "%s", jit_build_options);

          // this is a bit ugly
          // would be better to have the module return the value as value

          u32 fixed_local_size = 0;

          if (sscanf (jit_build_options, "-D FIXED_LOCAL_SIZE=%u", &fixed_local_size) == 1)
          {
            device_param->kernel_threads_min = fixed_local_size;
            device_param->kernel_threads_max = fixed_local_size;

            device_param->kernel_threads_fixed = true;
          }
          else if (sscanf (jit_build_options, "-D FORCED_THREAD_COUNT=%u", &fixed_local_size) == 1)
          {
            // FORCED_THREAD_COUNT is the same as FIXED_LOCAL_SIZE, but has no impact on the kernel jit

            device_param->kernel_threads_min = fixed_local_size;
            device_param->kernel_threads_max = fixed_local_size;

            device_param->kernel_threads_fixed = true;
          }
          else
          {
            // kernels specific minimum needs to be set so that self-test wont fail

            if (sscanf (jit_build_options, "-D FIXED_LOCAL_SIZE_COMP=%u", &fixed_local_size) == 1)
            {
              device_param->kernel_threads_min = fixed_local_size;
              // device_param->kernel_threads_max = fixed_local_size;

              device_param->overtune_unfriendly = true;
            }
          }

          // Every module builds this with hc_asprintf () and nothing downstream takes it over. The
          // copy into build_options_module_buf and the sscanf () reads are both done with it here.

          hcfree (jit_build_options);
        }
      }

      // A mode whose pure kernels run as a hash recipe, see hashconfig_init (). The module's own
      // options above still apply. Fast recipe kernels build only the entry point the
      // session runs, either _sxx or _mxx. See the kernel name below for that selection. The
      // slow kernel has neither.

      if (hashconfig->hash_recipe != NULL)
      {
        char *recipe_options = recipe_jit_build_options (hashconfig->hash_recipe, true);

        if (recipe_options != NULL)
        {
          const char *only = (hashconfig->opti_type & OPTI_TYPE_SINGLE_HASH) ? " -D RECIPE_SXX_ONLY" : " -D RECIPE_MXX_ONLY";

          if (hashconfig->attack_exec == ATTACK_EXEC_OUTSIDE_KERNEL) only = "";

          build_options_module_len += snprintf (BUILD_OPTIONS_MODULE_POS, BUILD_OPTIONS_MODULE_ROOM, " %s%s", recipe_options, only);

          hcfree (recipe_options);
        }
      }

      #undef BUILD_OPTIONS_MODULE_ROOM
      #undef BUILD_OPTIONS_MODULE_POS

      if ((size_t) build_options_module_len >= build_options_module_sz)
      {
        event_log_error (hashcat_ctx, "* Device #%u: Kernel build options exceed %u bytes.", device_id + 1, (u32) build_options_module_sz);

        return -1;
      }

      #if defined (DEBUG)
      if (user_options->quiet == false) event_log_warning (hashcat_ctx, "* Device #%u: build_options_module '%s'", device_id + 1, build_options_module_buf);
      #endif

      /**
       * device_name_chksum
       */

      char device_name_chksum[HCBUFSIZ_TINY] = { 0 };

      // The kernel source can depend on some JiT compiler macros which themself depend on the attack_modes.
      // ATTACK_MODE_ASSOCIATION slightly modifies ATTACK_MODE_STRAIGHT kernels, and ATTACK_MODE_HYBRID is
      // the only attack mode that compiles the five piece candidate assembly into the combinator kernels.
      // Two attack modes that build different source out of the same file must not share a cached kernel.

      u32 extra_value = ATTACK_MODE_NONE;

      if (user_options->attack_mode == ATTACK_MODE_ASSOCIATION) extra_value = ATTACK_MODE_ASSOCIATION;
      if (user_options->attack_mode == ATTACK_MODE_HYBRID)      extra_value = ATTACK_MODE_HYBRID;

      // and the five piece assembly is compiled in only for the masks that reach it, so two -a 12
      // runs can build different source out of the same file as well

      if (hashcat_ctx->mask_ctx->needs_middle == true) extra_value += 1;

      // and the device engine compiles its candidate array to a width the ruleset chose, so two rulesets
      // build different source out of the same file too. The general build options are not in the key,
      // only this and build_options_module_buf are, so a value that lived only in -D would let one
      // cached kernel serve a ruleset it was not built for.

      if (user_options_extra->attack_kern == ATTACK_KERN_PCFG)
      {
        extra_value += hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE].dev_maxword << 8;
        extra_value += hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE].dev_varlen  << 16;

        // pcfg_pt_case answers 0, 1 or 2, so it spans bits 17 and 18 and the next flag starts at 19.

        extra_value += pcfg_pt_case (hashconfig)                       << 17;
        extra_value += ((device_param->pcfg_pool_parts > 1) ? 1u : 0u) << 19;
        extra_value += (hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE].global_ctx.dev_omen ? 1u : 0u) << 20;
        extra_value += pcfg_omen_topreg (device_param)                                             << 21;
        extra_value += pcfg_dev_rules (hashcat_ctx->user_options)                                  << 22;
      }

      /**
       * kernel source filename
       */

      // The source is named before the key is built, because the key has to carry a digest of it.

      char source_file[KERNEL_PATH_SZ] = { 0 };

      generate_source_kernel_filename (user_options->slow_candidates, hashconfig->attack_exec, user_options_extra->attack_kern, kern_type, hashconfig->opti_type, folder_config->shared_dir, source_file);

      if (kernel_path_fits (hashcat_ctx, source_file) == false) return -1;

      if (hc_path_read (source_file) == false)
      {
        event_log_error (hashcat_ctx, "%s: %s", source_file, strerror (errno));

        return -1;
      }

      const u64 source_chksum = kernel_file_chksum (source_file);

      // Include a separate checksum for the module's options. A hash recipe produces
      // several kB of option text, which exceeded device_name_chksum. The snprintf () call
      // truncated the remaining text, so 2 recipes differing only in that text shared a
      // cached kernel. The paw64 () call also read past the buffer because it used the full
      // length reported by snprintf ().
      //
      // A module that asks for a cubin still gets PTX where NVRTC cannot build one for the device. The
      // seed keeps the two builds apart, so a change of NVRTC never loads one in place of the other.

      const bool native_cubin = nvrtc_native_cubin (hashcat_ctx, device_param, build_options_module_buf);

      const u64 options_chksum = paw64 (build_options_module_buf, (size_t) build_options_module_len, (native_cubin == true) ? 1 : 0);

      const size_t dnclen = snprintf (device_name_chksum, HCBUFSIZ_TINY, "%u-%016" PRIx64 "-%016" PRIx64 "-%d-%d-%s-%u-%u-%s-%d-%d-%d-%d-%u-%s-%s-%s-%d-%u-%u-%u-%u-%016" PRIx64
        // the same DEBUG marker as the shared key above, so a DEBUG main kernel never loads a release one
        #if defined (DEBUG)
        "-debug"
        #endif
        ,
        backend_ctx->kernel_build_id,
        backend_ctx->kernel_shared_chksum,
        source_chksum,
        backend_ctx->cuda_driver_version,
        backend_ctx->hip_runtimeVersion,
        (backend_ctx->metal_runtimeVersionStr != NULL) ? backend_ctx->metal_runtimeVersionStr : "",
        device_param->sm_major,
        device_param->sm_minor,
        (device_param->is_hip == true) ? device_param->gcnArchName : "",
        device_param->is_metal,
        device_param->metal_version,
        device_param->use_metal4,
        device_param->is_opencl,
        device_param->opencl_platform_vendor_id,
        device_param->device_name,
        device_param->opencl_device_version,
        device_param->opencl_driver_version,
        device_param->vector_width,
        hashconfig->kern_type,
        extra_value,
        (user_options->kernel_threads_chgd == true) ? user_options->kernel_threads : device_param->kernel_threads_max,
        get_current_arch(),
        options_chksum);

      const u64 chksum_main = paw64 (device_name_chksum, MIN (dnclen, (size_t) HCBUFSIZ_TINY - 1), 0);

      snprintf (device_name_chksum, HCBUFSIZ_TINY, "%016" PRIx64, chksum_main);

      snprintf (device_param->opencl_chksum, sizeof (device_param->opencl_chksum), "%016" PRIx64, chksum_main);

      /**
       * kernel cached filename
       */

      char cached_file[KERNEL_PATH_SZ] = { 0 };

      generate_cached_kernel_filename (user_options->slow_candidates, hashconfig->attack_exec, user_options_extra->attack_kern, kern_type, hashconfig->opti_type, folder_config->cache_dir, device_name_chksum, cached_file, device_param->is_metal);

      if (kernel_path_fits (hashcat_ctx, cached_file) == false) return -1;

      /**
       * load kernel
       */

      device_param->opencl_program[HC_DEV_PROGRAM_MAIN] = opencl_program_borrow (hashcat_ctx, device_param, backend_devices_idx, HC_DEV_PROGRAM_MAIN);

      const bool rc_load_kernel = (device_param->opencl_program[HC_DEV_PROGRAM_MAIN] != NULL) ? true : load_kernel (hashcat_ctx, device_param, "main_kernel", source_file, cached_file, build_options_module_buf, cache_disable_main, HC_DEV_PROGRAM_MAIN);

      if (rc_load_kernel == false)
      {
        event_log_error (hashcat_ctx, "* Device #%u: Kernel %s build failed.", device_param->device_id + 1, source_file);

        backend_kernel_build_warnings++;

        device_param->skipped_warning = true;
        continue;
      }
    }

    /**
     * word generator kernel
     */

    if (user_options->slow_candidates == true)
    {
    }
    else
    {
      if ((user_options->attack_mode != ATTACK_MODE_STRAIGHT) && (user_options->attack_mode != ATTACK_MODE_GENERIC) && (user_options->attack_mode != ATTACK_MODE_ASSOCIATION))
      {
        /**
         * kernel mp source filename
         */

        char source_file[KERNEL_PATH_SZ] = { 0 };

        generate_source_kernel_mp_filename (hashconfig->opti_type, hashconfig->opts_type, folder_config->shared_dir, source_file);

        if (kernel_path_fits (hashcat_ctx, source_file) == false) return -1;

        if (hc_path_read (source_file) == false)
        {
          event_log_error (hashcat_ctx, "%s: %s", source_file, strerror (errno));

          return -1;
        }

        /**
         * kernel mp cached filename
         */

        char cached_file[KERNEL_PATH_SZ] = { 0 };

        generate_cached_kernel_mp_filename (hashconfig->opti_type, hashconfig->opts_type, folder_config->cache_dir, device_name_chksum_amp_mp, cached_file, device_param->is_metal);

        if (kernel_path_fits (hashcat_ctx, cached_file) == false) return -1;

        device_param->opencl_program[HC_DEV_PROGRAM_MP] = opencl_program_borrow (hashcat_ctx, device_param, backend_devices_idx, HC_DEV_PROGRAM_MP);

        const bool rc_load_kernel = (device_param->opencl_program[HC_DEV_PROGRAM_MP] != NULL) ? true : load_kernel (hashcat_ctx, device_param, "mp_kernel", source_file, cached_file, build_options_buf, cache_disable, HC_DEV_PROGRAM_MP);

        if (rc_load_kernel == false)
        {
          event_log_error (hashcat_ctx, "* Device #%u: Kernel %s build failed.", device_param->device_id + 1, source_file);

          return -1;
        }
      }
    }

    /**
     * amplifier kernel
     */

    if (user_options->slow_candidates == true)
    {
    }
    else
    {
      if (hashconfig->attack_exec == ATTACK_EXEC_INSIDE_KERNEL)
      {

      }
      else
      {
        /**
         * kernel amp source filename
         */

        char source_file[KERNEL_PATH_SZ] = { 0 };

        generate_source_kernel_amp_filename (user_options_extra->attack_kern, folder_config->shared_dir, source_file);

        if (kernel_path_fits (hashcat_ctx, source_file) == false) return -1;

        if (hc_path_read (source_file) == false)
        {
          event_log_error (hashcat_ctx, "%s: %s", source_file, strerror (errno));

          return -1;
        }

        /**
         * kernel amp cached filename
         */

        char cached_file[KERNEL_PATH_SZ] = { 0 };

        generate_cached_kernel_amp_filename (user_options_extra->attack_kern, folder_config->cache_dir, device_name_chksum_amp_mp, cached_file, device_param->is_metal);

        if (kernel_path_fits (hashcat_ctx, cached_file) == false) return -1;

        device_param->opencl_program[HC_DEV_PROGRAM_AMP] = opencl_program_borrow (hashcat_ctx, device_param, backend_devices_idx, HC_DEV_PROGRAM_AMP);

        const bool rc_load_kernel = (device_param->opencl_program[HC_DEV_PROGRAM_AMP] != NULL) ? true : load_kernel (hashcat_ctx, device_param, "amp_kernel", source_file, cached_file, build_options_buf, cache_disable, HC_DEV_PROGRAM_AMP);

        if (rc_load_kernel == false)
        {
          event_log_error (hashcat_ctx, "* Device #%u: Kernel %s build failed.", device_param->device_id + 1, source_file);

          return -1;
        }
      }
    }

    /**
     * no more need for the compiler. cuda doesn't offer this function.
     * from opencl specs:
     * Calls to clBuildProgram, clCompileProgram or clLinkProgram after clUnloadPlatformCompiler will reload the compiler, if necessary, to build the appropriate program executable.
     */
    // Disabled after user reporting weird errors like CL_OUT_OF_HOST_MEMORY after calling
    /*
    if (device_param->is_opencl == true)
    {
      cl_platform_id platform_id = backend_ctx->opencl_platforms[device_param->opencl_platform_id];

      if (hc_clUnloadPlatformCompiler (hashcat_ctx, platform_id) == -1) return -1;
    }
    */

    // some algorithm collide too fast, make that impossible

    if (user_options->benchmark == true)
    {
      ((u32 *) hashes->digests_buf)[0] = -1U;
      ((u32 *) hashes->digests_buf)[1] = -1U;
      ((u32 *) hashes->digests_buf)[2] = -1U;
      ((u32 *) hashes->digests_buf)[3] = -1U;
    }

    /**
     * global buffers
     */

    const u64 size_total_fixed
      = device_param->size_fixed
      + size_sweep
      + size_extra_buffer1
      + size_extra_buffer2
      + size_extra_buffer3
      + size_extra_buffer4;

    if (size_total_fixed > device_param->device_available_mem)
    {
      event_log_error (hashcat_ctx, "* Device #%u: Not enough allocatable device memory for this hashlist/ruleset.", device_id + 1);

      backend_memory_hit_warnings++;

      device_param->skipped_warning = true;
      continue;
    }

    // The buffers sized by the hashlist must each fit in one allocation as well. OpenCL caps that
    // far below the device memory, and past it the runtime only reports CL_INVALID_BUFFER_SIZE.
    // OpenCL and Metal halve device_maxmem_alloc on a device that shares its memory with the host,
    // which budgets that memory but is not what the runtime enforces on one allocation.

    u64 size_hashlist_max = size_digests;

    size_hashlist_max = MAX (size_hashlist_max, size_plains);
    size_hashlist_max = MAX (size_hashlist_max, size_esalts);
    size_hashlist_max = MAX (size_hashlist_max, size_shown);
    size_hashlist_max = MAX (size_hashlist_max, size_salts);
    size_hashlist_max = MAX (size_hashlist_max, size_sweep);

    const bool maxmem_alloc_halved = ((device_param->is_opencl == true) || (device_param->is_metal == true)) && (device_param->device_host_unified_memory == 1);

    const u64 size_alloc_max = (maxmem_alloc_halved == true) ? (device_param->device_maxmem_alloc * 2) : device_param->device_maxmem_alloc;

    if (size_hashlist_max > size_alloc_max)
    {
      const u64 MiB = 1024 * 1024;

      event_log_error (hashcat_ctx, "* Device #%u: This hashlist needs a %" PRIu64 " MB buffer, but the device allows at most %" PRIu64 " MB in one allocation.", device_id + 1, (size_hashlist_max + MiB - 1) / MiB, size_alloc_max / MiB);

      backend_memory_hit_warnings++;

      device_param->skipped_warning = true;
      continue;
    }

    // Every backend allocates the same buffers here and fills them with the same bytes. The one
    // decision that is not shared is where the rule and mask tables live: CUDA and HIP put them in
    // the built program's constant memory, and the other two have no such place and allocate.

    if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_BITMAP_S1_A],    HC_DEV_BUF_BITMAP_S1_A,    bitmap_ctx->bitmap_size, NULL) == -1) return -1;
    if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_BITMAP_S1_B],    HC_DEV_BUF_BITMAP_S1_B,    bitmap_ctx->bitmap_size, NULL) == -1) return -1;
    if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_BITMAP_S1_C],    HC_DEV_BUF_BITMAP_S1_C,    bitmap_ctx->bitmap_size, NULL) == -1) return -1;
    if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_BITMAP_S1_D],    HC_DEV_BUF_BITMAP_S1_D,    bitmap_ctx->bitmap_size, NULL) == -1) return -1;
    if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_BITMAP_S2_A],    HC_DEV_BUF_BITMAP_S2_A,    bitmap_ctx->bitmap_size, NULL) == -1) return -1;
    if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_BITMAP_S2_B],    HC_DEV_BUF_BITMAP_S2_B,    bitmap_ctx->bitmap_size, NULL) == -1) return -1;
    if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_BITMAP_S2_C],    HC_DEV_BUF_BITMAP_S2_C,    bitmap_ctx->bitmap_size, NULL) == -1) return -1;
    if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_BITMAP_S2_D],    HC_DEV_BUF_BITMAP_S2_D,    bitmap_ctx->bitmap_size, NULL) == -1) return -1;
    if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_PLAIN_BUFS],     HC_DEV_BUF_PLAIN_BUFS,     size_plains,             NULL) == -1) return -1;
    if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_DIGESTS_BUF],    HC_DEV_BUF_DIGESTS_BUF,    size_digests,            NULL) == -1) return -1;
    if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_DIGESTS_SHOWN],  HC_DEV_BUF_DIGESTS_SHOWN,  size_shown,              NULL) == -1) return -1;
    if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_SALT_BUFS],      HC_DEV_BUF_SALT_BUFS,      size_salts,              NULL) == -1) return -1;
    if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_SWEEP_BUF],      HC_DEV_BUF_SWEEP_BUF,      size_sweep,              NULL) == -1) return -1;
    if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_RESULT],         HC_DEV_BUF_RESULT,         size_results,            NULL) == -1) return -1;
    if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_EXTRA0_BUF],     HC_DEV_BUF_EXTRA0_BUF,     size_extra_buffer1,      NULL) == -1) return -1;
    if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_EXTRA1_BUF],     HC_DEV_BUF_EXTRA1_BUF,     size_extra_buffer2,      NULL) == -1) return -1;
    if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_EXTRA2_BUF],     HC_DEV_BUF_EXTRA2_BUF,     size_extra_buffer3,      NULL) == -1) return -1;
    if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_EXTRA3_BUF],     HC_DEV_BUF_EXTRA3_BUF,     size_extra_buffer4,      NULL) == -1) return -1;
    if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_ST_DIGESTS_BUF], HC_DEV_BUF_ST_DIGESTS_BUF, size_st_digests,         NULL) == -1) return -1;
    if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_ST_SALTS_BUF],   HC_DEV_BUF_ST_SALTS_BUF,   size_st_salts,           NULL) == -1) return -1;
    if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_KERNEL_PARAM],   HC_DEV_BUF_KERNEL_PARAM,   size_kernel_params,      NULL) == -1) return -1;

    if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_BITMAP_S1_A], 0, bitmap_ctx->bitmap_s1_a, bitmap_ctx->bitmap_size) == -1) return -1;
    if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_BITMAP_S1_B], 0, bitmap_ctx->bitmap_s1_b, bitmap_ctx->bitmap_size) == -1) return -1;
    if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_BITMAP_S1_C], 0, bitmap_ctx->bitmap_s1_c, bitmap_ctx->bitmap_size) == -1) return -1;
    if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_BITMAP_S1_D], 0, bitmap_ctx->bitmap_s1_d, bitmap_ctx->bitmap_size) == -1) return -1;
    if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_BITMAP_S2_A], 0, bitmap_ctx->bitmap_s2_a, bitmap_ctx->bitmap_size) == -1) return -1;
    if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_BITMAP_S2_B], 0, bitmap_ctx->bitmap_s2_b, bitmap_ctx->bitmap_size) == -1) return -1;
    if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_BITMAP_S2_C], 0, bitmap_ctx->bitmap_s2_c, bitmap_ctx->bitmap_size) == -1) return -1;
    if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_BITMAP_S2_D], 0, bitmap_ctx->bitmap_s2_d, bitmap_ctx->bitmap_size) == -1) return -1;
    if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_DIGESTS_BUF], 0, hashes->digests_buf,     size_digests) == -1) return -1;
    if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_SALT_BUFS],   0, hashes->salts_buf,       size_salts) == -1) return -1;

    // autotune launches the sweep kernels before the first sweep launch, so it has to time the
    // launch the attack runs: the live salts only, packed exactly as salt_sweep_launch () packs them

    device_param->sweep_live_cnt = hashes->salts_cnt;

    if (device_param->salt_sweep == true)
    {
      u32 live_cnt = 0;

      for (u32 salt_pos = 0; salt_pos < hashes->salts_cnt; salt_pos++)
      {
        if (hashes->salts_shown[salt_pos] == 1) continue;

        device_param->sweep_buf_host[live_cnt] = salt_pos;

        live_cnt++;
      }

      device_param->sweep_live_cnt = live_cnt;

      if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_SWEEP_BUF], 0, device_param->sweep_buf_host, (u64) live_cnt * sizeof (u32)) == -1) return -1;
    }

    // modes multiplying the fixed secp256k1 base point get the comb table, built on the host
    // with the emulated device arithmetic, uploaded once per device

    if (hashconfig->opts_type & OPTS_TYPE_SECP256K1_GTABLE)
    {
      if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_GTABLE], HC_DEV_BUF_GTABLE, SECP256K1_COMB_TABLE_U32 * sizeof (u32), NULL) == -1) return -1;

      if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_GTABLE], 0, backend_ctx->secp256k1_gtable_host, SECP256K1_COMB_TABLE_U32 * sizeof (u32)) == -1) return -1;
    }

    // autotune grows this group of live salts, see autotune_sweep_group ()

    device_param->sweep_group_tuned = MIN (device_param->sweep_live_cnt, SWEEP_GROUP_FIRST);
    device_param->sweep_group_cnt   = device_param->sweep_group_tuned;
    device_param->sweep_group_work  = 0;

    /**
     * special buffers
     */

    if (user_options->slow_candidates == true)
    {
      if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_RULES_C], HC_DEV_BUF_RULES_C, size_rules_c, NULL) == -1) return -1;
    }
    else
    {
      // The device engine takes the same two buffers when it applies the rules itself: the whole ruleset
      // on the device, and the constant slice the kernel reads one chunk at a time. Without them the
      // staging copy has nothing to read from, which on Metal is "metal src buffer is invalid" at the
      // first launch.

      if ((user_options_extra->attack_kern == ATTACK_KERN_STRAIGHT) || ((user_options_extra->attack_kern == ATTACK_KERN_PCFG) && (pcfg_dev_rules (user_options) == 1)))
      {
        if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_RULES], HC_DEV_BUF_RULES, size_rules, NULL) == -1) return -1;

        if (hashconfig->attack_exec == ATTACK_EXEC_INSIDE_KERNEL)
        {
          bool taken = false;

          if (hc_dev_mem_const_symbol (hashcat_ctx, device_param, HC_DEV_BUF_RULES_C, "generic_constant", &taken) == -1) return -1;

          if (taken == false)
          {
            if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_RULES_C], HC_DEV_BUF_RULES_C, size_rules_c, NULL) == -1) return -1;
          }
        }
        else
        {
          if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_RULES_C], HC_DEV_BUF_RULES_C, size_rules_c, NULL) == -1) return -1;
        }

        if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_RULES], 0, straight_ctx->kernel_rules_buf, size_rules_src) == -1) return -1;
      }
      else if (user_options_extra->attack_kern == ATTACK_KERN_COMBI)
      {
        if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_COMBS],          HC_DEV_BUF_COMBS,          size_combs,      NULL) == -1) return -1;
        if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_COMBS_C],        HC_DEV_BUF_COMBS_C,        size_combs_c,    NULL) == -1) return -1;
        if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_ROOT_CSS_BUF],   HC_DEV_BUF_ROOT_CSS_BUF,   size_root_css,   NULL) == -1) return -1;
        if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_MARKOV_CSS_BUF], HC_DEV_BUF_MARKOV_CSS_BUF, size_markov_css, NULL) == -1) return -1;
      }
      else if (user_options_extra->attack_kern == ATTACK_KERN_BF)
      {
        if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_BFS],            HC_DEV_BUF_BFS,            size_bfs,        NULL) == -1) return -1;
        if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_ROOT_CSS_BUF],   HC_DEV_BUF_ROOT_CSS_BUF,   size_root_css,   NULL) == -1) return -1;
        if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_MARKOV_CSS_BUF], HC_DEV_BUF_MARKOV_CSS_BUF, size_markov_css, NULL) == -1) return -1;

        if (hashconfig->attack_exec == ATTACK_EXEC_INSIDE_KERNEL)
        {
          bool taken = false;

          if (hc_dev_mem_const_symbol (hashcat_ctx, device_param, HC_DEV_BUF_BFS_C, "generic_constant", &taken) == -1) return -1;

          if (taken == false)
          {
            if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_BFS_C], HC_DEV_BUF_BFS_C, size_bfs, NULL) == -1) return -1;
          }

          if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_TM_C], HC_DEV_BUF_TM_C, size_tm, NULL) == -1) return -1;
        }
        else
        {
          if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_BFS_C], HC_DEV_BUF_BFS_C, size_bfs, NULL) == -1) return -1;
          if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_TM_C],  HC_DEV_BUF_TM_C,  size_tm,  NULL) == -1) return -1;
        }
      }
    }

    if (size_esalts)
    {
      if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_ESALT_BUFS], HC_DEV_BUF_ESALT_BUFS, size_esalts, NULL) == -1) return -1;

      if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_ESALT_BUFS], 0, hashes->esalts_buf, size_esalts) == -1) return -1;
    }

    if (hashconfig->st_hash != NULL)
    {
      if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_ST_DIGESTS_BUF], 0, hashes->st_digests_buf, size_st_digests) == -1) return -1;
      if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_ST_SALTS_BUF],   0, hashes->st_salts_buf,   size_st_salts) == -1) return -1;

      if (size_esalts)
      {
        if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_ST_ESALTS_BUF], HC_DEV_BUF_ST_ESALTS_BUF, size_st_esalts, NULL) == -1) return -1;

        if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_ST_ESALTS_BUF], 0, hashes->st_esalts_buf, size_st_esalts) == -1) return -1;
      }
    }

    if (hc_dev_queue_flush (hashcat_ctx, device_param) == -1) return -1;

    /**
     * kernel args
     */

    device_param->kernel_param.bitmap_mask         = bitmap_ctx->bitmap_mask;

    // Where each part of the pcfg pool begins, in words. A part the run does not use is given a
    // start no index can reach, so the search in the kernel stops at the last part there is: the
    // start of a part beyond the last would not always fit the u32 it is carried in, and leaving
    // it to be compared against anyway would be relying on the pool ending exactly where it does.

    const u64 pool_at = device_param->size_pcfg_pool_part / 4;

    device_param->kernel_param.pcfg_pool_at1       = (device_param->pcfg_pool_parts > 1) ? (u32) (pool_at * 1) : 0xffffffff;
    device_param->kernel_param.pcfg_pool_at2       = (device_param->pcfg_pool_parts > 2) ? (u32) (pool_at * 2) : 0xffffffff;
    device_param->kernel_param.pcfg_pool_at3       = (device_param->pcfg_pool_parts > 3) ? (u32) (pool_at * 3) : 0xffffffff;
    device_param->kernel_param.salt_pos_host       = 0;
    device_param->kernel_param.loop_pos            = 0;
    device_param->kernel_param.loop_cnt            = 0;
    device_param->kernel_param.il_cnt              = 0;
    device_param->kernel_param.digests_cnt         = 0;
    device_param->kernel_param.digests_offset_host = 0;
    device_param->kernel_param.combs_mode          = 0;
    device_param->kernel_param.salt_repeat         = 0;
    device_param->kernel_param.pws_pos             = 0;
    device_param->kernel_param.gid_max             = 0;
    device_param->kernel_param.module_tune         = 0;
    device_param->kernel_param.salts_cnt           = device_param->sweep_live_cnt;

    device_param->kernel_loop_phases = 0;
    device_param->kernel_loop_lanes  = 0;

    // A module that runs its kernels in more than one way starts in the first one it lists. The
    // self-test runs a single candidate in it, and a run that keeps the minimum values after autotune
    // failed uses it at kernel_accel_min. autotune then times every way. The buffers hold the most
    // candidates any way takes, so the first need not be the one that takes the most.

    if (module_ctx->module_tune_variants != MODULE_DEFAULT)
    {
      tune_variant_t variants[TUNE_VARIANTS_MAX];

      const u32 variants_cnt = module_ctx->module_tune_variants (hashconfig, user_options, user_options_extra, hashes, device_param, variants, TUNE_VARIANTS_MAX);

      if (variants_cnt > 0)
      {
        device_param->kernel_param.module_tune = variants[0].module_tune;

        device_param->kernel_loop_phases = variants[0].loop_phases;
        device_param->kernel_loop_lanes  = variants[0].loop_lanes;
      }
    }

    device_param->kernel_params[ 0] = NULL; // hc_dev_kern_arg (device_param, HC_DEV_BUF_PWS_BUF);
    device_param->kernel_params[ 1] = hc_dev_kern_arg (device_param, HC_DEV_BUF_RULES_C);
    device_param->kernel_params[ 2] = hc_dev_kern_arg (device_param, HC_DEV_BUF_COMBS_C);
    device_param->kernel_params[ 3] = hc_dev_kern_arg (device_param, HC_DEV_BUF_BFS_C);
    device_param->kernel_params[ 4] = NULL; // hc_dev_kern_arg (device_param, HC_DEV_BUF_TMPS);
    device_param->kernel_params[ 5] = NULL; // hc_dev_kern_arg (device_param, HC_DEV_BUF_HOOKS);
    device_param->kernel_params[ 6] = hc_dev_kern_arg (device_param, HC_DEV_BUF_BITMAP_S1_A);
    device_param->kernel_params[ 7] = hc_dev_kern_arg (device_param, HC_DEV_BUF_BITMAP_S1_B);
    device_param->kernel_params[ 8] = hc_dev_kern_arg (device_param, HC_DEV_BUF_BITMAP_S1_C);
    device_param->kernel_params[ 9] = hc_dev_kern_arg (device_param, HC_DEV_BUF_BITMAP_S1_D);
    device_param->kernel_params[10] = hc_dev_kern_arg (device_param, HC_DEV_BUF_BITMAP_S2_A);
    device_param->kernel_params[11] = hc_dev_kern_arg (device_param, HC_DEV_BUF_BITMAP_S2_B);
    device_param->kernel_params[12] = hc_dev_kern_arg (device_param, HC_DEV_BUF_BITMAP_S2_C);
    device_param->kernel_params[13] = hc_dev_kern_arg (device_param, HC_DEV_BUF_BITMAP_S2_D);
    device_param->kernel_params[14] = hc_dev_kern_arg (device_param, HC_DEV_BUF_PLAIN_BUFS);
    device_param->kernel_params[15] = hc_dev_kern_arg (device_param, HC_DEV_BUF_DIGESTS_BUF);
    device_param->kernel_params[16] = hc_dev_kern_arg (device_param, HC_DEV_BUF_DIGESTS_SHOWN);
    device_param->kernel_params[17] = hc_dev_kern_arg (device_param, HC_DEV_BUF_SALT_BUFS);
    device_param->kernel_params[18] = hc_dev_kern_arg (device_param, HC_DEV_BUF_ESALT_BUFS);
    device_param->kernel_params[19] = hc_dev_kern_arg (device_param, HC_DEV_BUF_RESULT);
    // the extra0 slot has one owner: a mode that takes the comb table cannot run the salt sweep

    if ((hashconfig->opts_type & OPTS_TYPE_SECP256K1_GTABLE) && (device_param->salt_sweep == true))
    {
      event_log_error (hashcat_ctx, "The secp256k1 comb table and the salt sweep both want the extra0 kernel buffer slot.");

      return -1;
    }

    // a device running the sweep reads the packed live salts through the extra0 slot; the sweep
    // modes so far have no extra buffer of their own

    if (hashconfig->opts_type & OPTS_TYPE_SECP256K1_GTABLE)
    {
      device_param->kernel_params[20] = hc_dev_kern_arg (device_param, HC_DEV_BUF_GTABLE);
    }
    else if (device_param->salt_sweep == true)
    {
      device_param->kernel_params[20] = hc_dev_kern_arg (device_param, HC_DEV_BUF_SWEEP_BUF);
    }
    else
    {
      device_param->kernel_params[20] = hc_dev_kern_arg (device_param, HC_DEV_BUF_EXTRA0_BUF);
    }
    device_param->kernel_params[21] = hc_dev_kern_arg (device_param, HC_DEV_BUF_EXTRA1_BUF);
    device_param->kernel_params[22] = hc_dev_kern_arg (device_param, HC_DEV_BUF_EXTRA2_BUF);
    device_param->kernel_params[23] = hc_dev_kern_arg (device_param, HC_DEV_BUF_EXTRA3_BUF);
    device_param->kernel_params[24] = hc_dev_kern_arg (device_param, HC_DEV_BUF_KERNEL_PARAM);
    device_param->kernel_params[25] = hc_dev_kern_arg (device_param, HC_DEV_BUF_PCFG_CELLS);
    for (u32 i = 0; i < PCFG_POOL_PARTS; i++) device_param->kernel_params[26 + i] = hc_dev_kern_arg_pool (device_param, i);

    device_param->kernel_params[26 + PCFG_POOL_PARTS] = hc_dev_kern_arg (device_param, HC_DEV_BUF_PCFG_WMAP);

    if (user_options->slow_candidates == true)
    {
    }
    else
    {
      device_param->kernel_params_mp_buf64[3] = 0;
      device_param->kernel_params_mp_buf32[4] = 0;
      device_param->kernel_params_mp_buf32[5] = 0;
      device_param->kernel_params_mp_buf32[6] = 0;
      device_param->kernel_params_mp_buf32[7] = 0;
      device_param->kernel_params_mp_buf64[8] = 0;
      device_param->kernel_params_mp_buf64[9] = 0;

      if (hashconfig->opti_type & OPTI_TYPE_OPTIMIZED_KERNEL)
      {
        device_param->kernel_params_mp[0] = hc_dev_kern_arg (device_param, HC_DEV_BUF_COMBS);
      }
      else
      {
        if ((user_options->attack_mode == ATTACK_MODE_HYBRID) && (user_options_extra->base_source != BASE_SOURCE_MASK))
        {
          device_param->kernel_params_mp[0] = hc_dev_kern_arg (device_param, HC_DEV_BUF_COMBS);
        }
        else
        {
          device_param->kernel_params_mp[0] = NULL; // (hashconfig->attack_exec == ATTACK_EXEC_INSIDE_KERNEL)
                                                    // ? hc_dev_kern_arg (device_param, HC_DEV_BUF_PWS_BUF)
                                                    // : hc_dev_kern_arg (device_param, HC_DEV_BUF_PWS_AMP_BUF);
        }
      }

      device_param->kernel_params_mp[1] = hc_dev_kern_arg (device_param, HC_DEV_BUF_ROOT_CSS_BUF);
      device_param->kernel_params_mp[2] = hc_dev_kern_arg (device_param, HC_DEV_BUF_MARKOV_CSS_BUF);

      device_param->kernel_params_mp[3] = &device_param->kernel_params_mp_buf64[3];
      device_param->kernel_params_mp[4] = &device_param->kernel_params_mp_buf32[4];
      device_param->kernel_params_mp[5] = &device_param->kernel_params_mp_buf32[5];
      device_param->kernel_params_mp[6] = &device_param->kernel_params_mp_buf32[6];
      device_param->kernel_params_mp[7] = &device_param->kernel_params_mp_buf32[7];
      device_param->kernel_params_mp[8] = &device_param->kernel_params_mp_buf64[8];
      device_param->kernel_params_mp[9] = &device_param->kernel_params_mp_buf64[9];

      device_param->kernel_params_mp_l_buf64[ 3] = 0;
      device_param->kernel_params_mp_l_buf32[ 4] = 0;
      device_param->kernel_params_mp_l_buf32[ 5] = 0;
      device_param->kernel_params_mp_l_buf32[ 6] = 0;
      device_param->kernel_params_mp_l_buf32[ 7] = 0;
      device_param->kernel_params_mp_l_buf32[ 8] = 0;
      device_param->kernel_params_mp_l_buf64[ 9] = 0;
      device_param->kernel_params_mp_l_buf64[10] = 0;

      device_param->kernel_params_mp_l[ 0] = NULL; // (hashconfig->attack_exec == ATTACK_EXEC_INSIDE_KERNEL)
                                                   // ? hc_dev_kern_arg (device_param, HC_DEV_BUF_PWS_BUF)
                                                   // : hc_dev_kern_arg (device_param, HC_DEV_BUF_PWS_AMP_BUF);

      device_param->kernel_params_mp_l[ 1] = hc_dev_kern_arg (device_param, HC_DEV_BUF_ROOT_CSS_BUF);
      device_param->kernel_params_mp_l[ 2] = hc_dev_kern_arg (device_param, HC_DEV_BUF_MARKOV_CSS_BUF);

      device_param->kernel_params_mp_l[ 3] = &device_param->kernel_params_mp_l_buf64[ 3];
      device_param->kernel_params_mp_l[ 4] = &device_param->kernel_params_mp_l_buf32[ 4];
      device_param->kernel_params_mp_l[ 5] = &device_param->kernel_params_mp_l_buf32[ 5];
      device_param->kernel_params_mp_l[ 6] = &device_param->kernel_params_mp_l_buf32[ 6];
      device_param->kernel_params_mp_l[ 7] = &device_param->kernel_params_mp_l_buf32[ 7];
      device_param->kernel_params_mp_l[ 8] = &device_param->kernel_params_mp_l_buf32[ 8];
      device_param->kernel_params_mp_l[ 9] = &device_param->kernel_params_mp_l_buf64[ 9];
      device_param->kernel_params_mp_l[10] = &device_param->kernel_params_mp_l_buf64[10];

      device_param->kernel_params_mp_r_buf64[3] = 0;
      device_param->kernel_params_mp_r_buf32[4] = 0;
      device_param->kernel_params_mp_r_buf32[5] = 0;
      device_param->kernel_params_mp_r_buf32[6] = 0;
      device_param->kernel_params_mp_r_buf32[7] = 0;
      device_param->kernel_params_mp_r_buf64[8] = 0;

      device_param->kernel_params_mp_r[0] = hc_dev_kern_arg (device_param, HC_DEV_BUF_BFS);
      device_param->kernel_params_mp_r[1] = hc_dev_kern_arg (device_param, HC_DEV_BUF_ROOT_CSS_BUF);
      device_param->kernel_params_mp_r[2] = hc_dev_kern_arg (device_param, HC_DEV_BUF_MARKOV_CSS_BUF);

      device_param->kernel_params_mp_r[3] = &device_param->kernel_params_mp_r_buf64[3];
      device_param->kernel_params_mp_r[4] = &device_param->kernel_params_mp_r_buf32[4];
      device_param->kernel_params_mp_r[5] = &device_param->kernel_params_mp_r_buf32[5];
      device_param->kernel_params_mp_r[6] = &device_param->kernel_params_mp_r_buf32[6];
      device_param->kernel_params_mp_r[7] = &device_param->kernel_params_mp_r_buf32[7];
      device_param->kernel_params_mp_r[8] = &device_param->kernel_params_mp_r_buf64[8];

      device_param->kernel_params_amp_buf32[5] = 0; // combs_mode
      device_param->kernel_params_amp_buf64[6] = 0; // gid_max
      device_param->kernel_params_amp_buf32[7] = 0; // pws_cnt

      device_param->kernel_params_amp[0] = NULL; // hc_dev_kern_arg (device_param, HC_DEV_BUF_PWS_BUF);
      device_param->kernel_params_amp[1] = NULL; // hc_dev_kern_arg (device_param, HC_DEV_BUF_PWS_AMP_BUF);
      device_param->kernel_params_amp[2] = hc_dev_kern_arg (device_param, HC_DEV_BUF_RULES_C);
      device_param->kernel_params_amp[3] = hc_dev_kern_arg (device_param, HC_DEV_BUF_COMBS_C);
      device_param->kernel_params_amp[4] = hc_dev_kern_arg (device_param, HC_DEV_BUF_BFS_C);

      device_param->kernel_params_amp[5] = &device_param->kernel_params_amp_buf32[5];
      device_param->kernel_params_amp[6] = &device_param->kernel_params_amp_buf64[6];
      device_param->kernel_params_amp[7] = &device_param->kernel_params_amp_buf32[7];

      device_param->kernel_params_tm[0] = hc_dev_kern_arg (device_param, HC_DEV_BUF_BFS_C);
      device_param->kernel_params_tm[1] = hc_dev_kern_arg (device_param, HC_DEV_BUF_TM_C);
    }

    device_param->kernel_params_memset_buf32[1] = 0; // value
    device_param->kernel_params_memset_buf64[2] = 0; // gid_max

    device_param->kernel_params_memset[0] = NULL;
    device_param->kernel_params_memset[1] = &device_param->kernel_params_memset_buf32[1];
    device_param->kernel_params_memset[2] = &device_param->kernel_params_memset_buf64[2];

    device_param->kernel_params_bzero_buf64[1] = 0; // gid_max

    device_param->kernel_params_bzero[0] = NULL;
    device_param->kernel_params_bzero[1] = &device_param->kernel_params_bzero_buf64[1];

    device_param->kernel_params_atinit_buf64[1] = 0; // gid_max

    device_param->kernel_params_atinit[0] = NULL;
    device_param->kernel_params_atinit[1] = &device_param->kernel_params_atinit_buf64[1];

    device_param->kernel_params_utf8toutf16le_buf64[1] = 0; // gid_max

    device_param->kernel_params_utf8toutf16le[0] = NULL;
    device_param->kernel_params_utf8toutf16le[1] = &device_param->kernel_params_utf8toutf16le_buf64[1];

    device_param->kernel_params_decompress_buf64[3] = 0; // gid_max

    device_param->kernel_params_decompress[0] = NULL; // hc_dev_kern_arg (device_param, HC_DEV_BUF_PWS_IDX);
    device_param->kernel_params_decompress[1] = NULL; // hc_dev_kern_arg (device_param, HC_DEV_BUF_PWS_COMP_BUF);
    device_param->kernel_params_decompress[2] = NULL; // (hashconfig->attack_exec == ATTACK_EXEC_INSIDE_KERNEL)
                                                      // ? hc_dev_kern_arg (device_param, HC_DEV_BUF_PWS_BUF)
                                                      // : hc_dev_kern_arg (device_param, HC_DEV_BUF_PWS_AMP_BUF);

    device_param->kernel_params_decompress[3] = &device_param->kernel_params_decompress_buf64[3];

    /**
     * kernel name
     */

    const int rc = backend_session_setup_kernel_types (hashcat_ctx, device_param, kern_type);

    if (rc == -2)
    {
      backend_kernel_create_warnings++;

      continue;
    }

    if (rc == -1) return -1;

    // Every pipeline of this device exists now, so the archives that were not read from the cache
    // can be written, where the other backends wrote their binary at the end of the build.

    #if defined (__APPLE__)
    if (device_param->is_metal == true)
    {
      for (u32 program = 0; program < HC_DEV_PROGRAM_CNT; program++)
      {
        hc_mtlArchiveFlush (hashcat_ctx, device_param, program);
      }
    }
    #endif // __APPLE__

    // Everything below is the same work on every backend. The three argument binds are not: OpenCL
    // binds them to the kernel object once, where the other three pass them at launch.

    // zero some data buffers

    if (run_kernel_bzero (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_PLAIN_BUFS],    device_param->size_plains) == -1) return -1;
    if (run_kernel_bzero (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_DIGESTS_SHOWN], device_param->size_shown) == -1) return -1;
    if (run_kernel_bzero (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_RESULT],        device_param->size_results) == -1) return -1;

    // special buffers

    if (user_options->slow_candidates == true)
    {
      if (run_kernel_bzero (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_RULES_C], size_rules_c) == -1) return -1;
    }
    else
    {
      if ((user_options_extra->attack_kern == ATTACK_KERN_STRAIGHT) || ((user_options_extra->attack_kern == ATTACK_KERN_PCFG) && (pcfg_dev_rules (user_options) == 1)))
      {
        if (run_kernel_bzero (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_RULES_C], size_rules_c) == -1) return -1;
      }
      else if (user_options_extra->attack_kern == ATTACK_KERN_COMBI)
      {
        if (run_kernel_bzero (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_COMBS],          size_combs) == -1) return -1;
        if (run_kernel_bzero (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_COMBS_C],        size_combs_c) == -1) return -1;
        if (run_kernel_bzero (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_ROOT_CSS_BUF],   size_root_css) == -1) return -1;
        if (run_kernel_bzero (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_MARKOV_CSS_BUF], size_markov_css) == -1) return -1;
      }
      else if (user_options_extra->attack_kern == ATTACK_KERN_BF)
      {
        if (run_kernel_bzero (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_BFS],            size_bfs) == -1) return -1;
        if (run_kernel_bzero (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_BFS_C],          size_bfs) == -1) return -1;
        if (run_kernel_bzero (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_TM_C],           size_tm) == -1) return -1;
        if (run_kernel_bzero (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_ROOT_CSS_BUF],   size_root_css) == -1) return -1;
        if (run_kernel_bzero (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_MARKOV_CSS_BUF], size_markov_css) == -1) return -1;
      }
    }

    if (user_options->slow_candidates == true)
    {
    }
    else
    {
      if (user_options->attack_mode == ATTACK_MODE_HYBRID)
      {
        // prepare mp

        // The padding byte belongs to whatever ends the candidate. It is the mask for -a 6 and for a
        // -a 12 whose mask amplifies the word, and it is the word for -a 7 and for a -a 12 whose
        // mask is the base word.

        if ((user_options->attack_mode == ATTACK_MODE_HYBRID) && (user_options_extra->base_source != BASE_SOURCE_MASK))
        {
          device_param->kernel_params_mp_buf32[5] = 0;
          device_param->kernel_params_mp_buf32[6] = 0;
          device_param->kernel_params_mp_buf32[7] = 0;

          if (hashconfig->opts_type & OPTS_TYPE_PT_ADD01)     device_param->kernel_params_mp_buf32[5] = full01;
          if (hashconfig->opts_type & OPTS_TYPE_PT_ADD06)     device_param->kernel_params_mp_buf32[5] = full06;
          if (hashconfig->opts_type & OPTS_TYPE_PT_ADD80)     device_param->kernel_params_mp_buf32[5] = full80;
          if (hashconfig->opts_type & OPTS_TYPE_PT_ADDBITS14) device_param->kernel_params_mp_buf32[6] = 1;
          if (hashconfig->opts_type & OPTS_TYPE_PT_ADDBITS15) device_param->kernel_params_mp_buf32[7] = 1;
        }
        else
        {
          device_param->kernel_params_mp_buf32[5] = 0;
          device_param->kernel_params_mp_buf32[6] = 0;
          device_param->kernel_params_mp_buf32[7] = 0;
        }

        if (device_param->is_opencl == true)
        {
          for (u32 i = 0; i < 3; i++)
          {
            if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_MP], i, sizeof (cl_mem), device_param->kernel_params_mp[i]) == -1) return -1;
          }
        }
      }
      else if (user_options->attack_mode == ATTACK_MODE_BF)
      {
        // prepare mp_r and mp_l

        device_param->kernel_params_mp_l_buf32[6] = 0;
        device_param->kernel_params_mp_l_buf32[7] = 0;
        device_param->kernel_params_mp_l_buf32[8] = 0;

        if (hashconfig->opts_type & OPTS_TYPE_PT_ADD01)     device_param->kernel_params_mp_l_buf32[6] = full01;
        if (hashconfig->opts_type & OPTS_TYPE_PT_ADD06)     device_param->kernel_params_mp_l_buf32[6] = full06;
        if (hashconfig->opts_type & OPTS_TYPE_PT_ADD80)     device_param->kernel_params_mp_l_buf32[6] = full80;
        if (hashconfig->opts_type & OPTS_TYPE_PT_ADDBITS14) device_param->kernel_params_mp_l_buf32[7] = 1;
        if (hashconfig->opts_type & OPTS_TYPE_PT_ADDBITS15) device_param->kernel_params_mp_l_buf32[8] = 1;

        if (device_param->is_opencl == true)
        {
          for (u32 i = 0; i < 3; i++)
          {
            if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_MP_L], i, sizeof (cl_mem), device_param->kernel_params_mp_l[i]) == -1) return -1;
            if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_MP_R], i, sizeof (cl_mem), device_param->kernel_params_mp_r[i]) == -1) return -1;
          }
        }
      }
    }

    u32 threads_per_block = 32;

    if (device_param->is_cuda == true)
    {
      const int kern_run = find_tuning_function (hashcat_ctx, device_param);

      CUfunction func = device_param->cuda_function[kern_run_to_slot (kern_run)];

      threads_per_block = cuda_query_threads_per_block (hashcat_ctx, func);

      const u32 num_regs = cuda_query_num_regs (hashcat_ctx, func);

      if (num_regs)
      {
        u32 threads_per_block_with_regs = (floor) ((float) device_param->regsPerBlock / num_regs);

        if (threads_per_block_with_regs == 0)
        {
          // prevent threads_per_block from resulting in 0 due to a bug on the runtime
          threads_per_block_with_regs = threads_per_block;
        }

        if (threads_per_block_with_regs > device_param->device_preferred_wgs_multiple) threads_per_block_with_regs -= threads_per_block_with_regs % device_param->device_preferred_wgs_multiple;

        threads_per_block = MIN (threads_per_block, threads_per_block_with_regs);
      }
    }
    else if (device_param->is_hip == true)
    {
      const int kern_run = find_tuning_function (hashcat_ctx, device_param);

      hipFunction_t func = device_param->hip_function[kern_run_to_slot (kern_run)];

      threads_per_block = hip_query_threads_per_block (hashcat_ctx, func);

      const u32 num_regs = hip_query_num_regs (hashcat_ctx, func);

      if (num_regs)
      {
        u32 threads_per_block_with_regs = (floor) ((float) device_param->regsPerBlock / num_regs);

        if (threads_per_block_with_regs == 0)
        {
          // https://rocm.docs.amd.com/projects/HIP/en/docs-develop/doxygen/html/bug.html
          // HIP-Clang always returns 0 for regsPerBlock due to a known bug
          // prevent threads_per_block from resulting in 0, otherwise hashcat crashes
          threads_per_block_with_regs = threads_per_block;
        }

        if (threads_per_block_with_regs > device_param->device_preferred_wgs_multiple) threads_per_block_with_regs -= threads_per_block_with_regs % device_param->device_preferred_wgs_multiple;

        threads_per_block = MIN (threads_per_block, threads_per_block_with_regs);
      }
    }
    else if (device_param->is_opencl == true)
    {
      const int kern_run = find_tuning_function (hashcat_ctx, device_param);

      cl_kernel kernel = device_param->opencl_kernel[kern_run_to_slot (kern_run)];

      threads_per_block = opencl_query_threads_per_block (hashcat_ctx, device_param, kernel);

      // num_regs check should be included in opencl's CL_KERNEL_WORK_GROUP_SIZE
    }
    else if (device_param->is_metal == true)
    {
      // Ask the pipeline what it will take, the way the other three runtimes are asked.
      // device_preferred_wgs_multiple is the width of a wave, not the ceiling of a threadgroup, and
      // this becomes kernel_threads_max below. It stays as the answer where the pipeline has none,
      // and as the whole answer off Apple, where there is no Metal to ask.

      threads_per_block = device_param->device_preferred_wgs_multiple;

      #if defined (__APPLE__)

      const int kern_run = find_tuning_function (hashcat_ctx, device_param);

      mtl_pipeline pipeline = device_param->metal_pipeline[kern_run_to_slot (kern_run)];

      u32 wgs = 0;

      if ((pipeline != NULL) && (get_metal_kernel_wgs (hashcat_ctx, pipeline, &wgs) == 0) && (wgs > 0))
      {
        threads_per_block = wgs;
      }

      #endif
    }

    u32 local_size_bytes = 0;

    if ((device_param->is_cuda == true) || (device_param->is_hip == true) || (device_param->is_opencl == true))
    {
      if (device_param->is_cuda   == true) local_size_bytes = cuda_query_max_local_size_bytes   (hashcat_ctx, device_param);
      if (device_param->is_hip    == true) local_size_bytes = hip_query_max_local_size_bytes    (hashcat_ctx, device_param);
      if (device_param->is_opencl == true) local_size_bytes = opencl_query_max_local_size_bytes (hashcat_ctx, device_param);
      #if defined (__APPLE__)
      if (device_param->is_metal  == true) local_size_bytes = metal_query_max_local_size_bytes  (hashcat_ctx, device_param);
      #endif
    }

    if (user_options->kernel_threads_chgd == true)
    {
      if (threads_per_block < user_options->kernel_threads)
      {
        event_log_warning (hashcat_ctx, "* Device #%u: The requested thread size '%d' exceeds the recommended limit of the backend runtime '%d'.", device_id + 1, user_options->kernel_threads, threads_per_block);
      }
    }

    if ((threads_per_block >= device_param->kernel_threads_min) && (threads_per_block <= device_param->kernel_threads_max))
    {
      //printf ("auto thread max: %d\n", threads_per_block);
      device_param->kernel_threads_max = threads_per_block;
    }

    const u32 threads_per_block_p2f = threads_per_block / (threads_per_block & -threads_per_block);

    if ((threads_per_block_p2f >= device_param->kernel_threads_min) && (threads_per_block_p2f <= device_param->kernel_threads_max))
    {
      //printf ("auto thread min: %d\n", threads_per_block_p2f);
      device_param->kernel_threads_min = threads_per_block_p2f;
    }

    // A kernel that keeps a lot of private memory per work item cannot fill a wide workgroup: the
    // private memory is what caps occupancy, so widening the group buys nothing and the spilled
    // scratch grows until it stops fitting. PKZIP's inflate kernels are the case in hand at 77,688
    // bytes per work item, where a typical kernel sits under a kilobyte, and the difference between a
    // wide group and the native width is 2.5x on an RTX 4090 and 3.2x on an RX 7900 XTX.
    //
    // A module that knows this says so with OPTS_TYPE_NATIVE_THREADS, and the ones shipped here do.
    // This is the safety net for the modules nobody here can see: a third-party plugin whose author
    // never measured it still gets a launch the hardware can hold, rather than one that spills until
    // the memory check starts refusing it.
    //
    // Both bounds are pinned, not just the maximum. Lowering only the maximum leaves the minimum at
    // whatever threads_per_block_p2f produced, which is 1 for a power-of-two width, and autotune then
    // walks below the native count: measured 1205 MH/s at 16 threads against 1779 at 32.
    //
    // The native count has to lie within the module's own bounds, the rule the OPTS_TYPE_NATIVE_THREADS
    // setup follows as well. A module that fixes its thread count needs exactly that many: argon2 and
    // yescrypt run one lane or one hash as a group of 32 cooperating threads. On an Intel Arc A770 the
    // native count is 8, and pinning to it gave argon2 a quarter of its threads, which computes a wrong
    // digest, and made every yescrypt launch fail with CL_INVALID_WORK_GROUP_SIZE.

    // GPUs only. A CPU runtime reports private memory on a different scale entirely - Intel's answers
    // 4864 bytes for MD5 and 10112 for argon2 where a GPU says 288 - so the threshold below means
    // nothing there, and a CPU device is running one work item per core regardless.
    //
    // Not on Intel's GPU runtime either. It answers CL_KERNEL_PRIVATE_MEM_SIZE for a whole hardware
    // thread, which runs as many work items as the kernel's SIMD width, and its native count is
    // CL_DEVICE_NUM_THREADS_PER_EU_INTEL, which is not a group width. A narrow group does not win
    // there even for a kernel that is spill-heavy per work item. On an Arc A770, MD6 (256) at 16,392
    // bytes per work item runs the same from 8 to 128 threads, and NetNTLMv1, read as 8448 bytes
    // where a work item holds 528, runs 2.2x faster at 64 than at 8.

    const bool intel_runtime = (device_param->is_opencl == true) && (device_param->opencl_platform_vendor_id == VENDOR_ID_INTEL_SDK);

    const bool spill_guard_applies = ((device_param->opencl_device_type & CL_DEVICE_TYPE_GPU) != 0) && (intel_runtime == false);

    if ((local_size_bytes >= SPILL_HEAVY_PRIVATE_BYTES)
     && (spill_guard_applies == true)
     && ((hashconfig->opts_type & OPTS_TYPE_NATIVE_THREADS) == 0)
     && ((hashconfig->opts_type & OPTS_TYPE_MAXIMUM_THREADS) == 0)
     && (user_options->kernel_threads_chgd == false)
     && (device_param->device_preferred_wgs_multiple > 0))
    {
      const u32 native_threads = device_param->device_preferred_wgs_multiple;

      if ((native_threads >= device_param->kernel_threads_min) && (native_threads < device_param->kernel_threads_max) && (native_threads > 0))
      {
        if ((user_options->quiet == false) && (user_options->machine_readable == false))
        {
          event_log_warning (hashcat_ctx, "* Device #%u: Kernel uses %u bytes of private memory per work item, too much to fill a workgroup of %u.", device_id + 1, local_size_bytes, device_param->kernel_threads_max);
          event_log_warning (hashcat_ctx, "             Using the native thread count %u instead. A module can state this itself with OPTS_TYPE_NATIVE_THREADS.", native_threads);
          event_log_warning (hashcat_ctx, NULL);
        }

        device_param->kernel_threads_min = native_threads;
        device_param->kernel_threads_max = native_threads;
      }
    }

    // this is required because inside the kernels there is this:
    // __local pw_t s_pws[64];

    if ((user_options->attack_mode == ATTACK_MODE_STRAIGHT)
     || (user_options->attack_mode == ATTACK_MODE_GENERIC)
     || (user_options->attack_mode == ATTACK_MODE_ASSOCIATION)
     || (user_options->slow_candidates == true))
    {
      if (hashconfig->attack_exec == ATTACK_EXEC_INSIDE_KERNEL)
      {
        if (hashconfig->opti_type & OPTI_TYPE_OPTIMIZED_KERNEL)
        {
          // not required
        }
        else
        {
          device_param->kernel_threads_min = MIN (device_param->kernel_threads_min, 64);
          device_param->kernel_threads_max = MIN (device_param->kernel_threads_max, 64);

          device_param->overtune_unfriendly = true;
        }
      }
    }

    /**
     * now everything that depends on threads and accel, basically dynamic workload
     */

    //    u32 kernel_threads = get_kernel_threads (device_param);

    // A thread count the module fixed is left alone. An OpenCL kernel built with a fixed local size
    // only launches with exactly that size, so capping it fails every launch with
    // CL_INVALID_WORK_GROUP_SIZE.

    if ((user_options->attack_mode == ATTACK_MODE_ASSOCIATION) && (device_param->kernel_threads_fixed == false))
    {
      // the smaller the kernel_threads the more accurate we can set kernel_accel
      // in autotune. in this attack mode kernel_power is limited by salts_cnt so we
      // do not have a lot of options left.

      device_param->kernel_threads_min = MIN (device_param->kernel_threads_min, 64);
      device_param->kernel_threads_max = MIN (device_param->kernel_threads_max, 64);

      device_param->overtune_unfriendly = true;
    }

    device_param->kernel_threads = 0;
    device_param->kernel_accel = 0;

    u32 kernel_threads_min = device_param->kernel_threads_min;
    u32 kernel_threads_max = device_param->kernel_threads_max;

    // A mode that sets OPTS_TYPE_ACCEL_WHOLE_WAVES runs one candidate per work group at an accel
    // its tuning fixed from the memory. A launch runs its work groups in waves of as many as all
    // the processors hold, and a last wave that is only part filled costs most of a full one. On
    // an RTX A400, yescrypt at r=32 ran 213 H/s at 42 work groups, one full wave there, and
    // 156 H/s at 48. So once the accel reaches a full wave and its last wave is less than two
    // thirds full, that wave is dropped. A fuller last wave costs about what it brings: on a
    // Radeon Pro W7800, 1024 work groups, 2.93 waves, ran 5 percent faster than 700. Below one
    // wave the memory sets the accel, and it stays. A count from -n is taken as given.

    if (((hashconfig->opts_type & OPTS_TYPE_ACCEL_WHOLE_WAVES) != 0) && (user_options->kernel_accel_chgd == false))
    {
      const u32 wave = backend_kernel_wave (hashcat_ctx, hashconfig, device_param, HC_DEV_KERN_2, kernel_threads_max);

      if ((wave > 0) && (device_param->kernel_accel_max >= wave))
      {
        const u32 part = device_param->kernel_accel_max % wave;

        if ((wave * 2) > (part * 3)) device_param->kernel_accel_max -= part;

        device_param->kernel_accel_min = MIN (device_param->kernel_accel_min, device_param->kernel_accel_max);
      }
    }

    u32 kernel_accel_min = device_param->kernel_accel_min;
    u32 kernel_accel_max = device_param->kernel_accel_max;

    // check if there's enough host memory left for upcoming allocations, otherwise reduce skip device and present user an option to deal with

    u64 accel_limit_host = 0;

    if (get_free_memory (&accel_limit_host) == false)
    {
      const u64 GiB4 = 4ULL * 1024 * 1024 * 1024;

      event_log_warning (hashcat_ctx, "Couldn't query the OS for free memory, assuming 4GiB is available per compute device");

      accel_limit_host = GiB4;
    }
    else
    {
      // Host memory is shared with the OS, the page cache and whatever else is running, and unlike
      // device memory it can be taken away after the budget is set. The margin stays.

      accel_limit_host = accel_limit_host - (accel_limit_host * 0.34);

      accel_limit_host /= backend_ctx->backend_devices_active;

      // even tho let's not be greedy

      const u64 GiB8 = 8ULL * 1024 * 1024 * 1024;

      accel_limit_host = MIN (accel_limit_host, GiB8);
    }

    // device_available_mem belongs to the physical device, so every clone sharing it has to budget
    // against its own share rather than against the whole. accel_limit_host above already divides for
    // the same reason. Without this a bridge with ten units passes ten independent checks and then the
    // sum, which nothing ever computes, is what runs the machine out of memory.

    const u32 device_sharers = backend_device_sharers (backend_ctx, device_param);

    const u64 device_available_mem_share = device_param->device_available_mem / device_sharers;

    // Opposite direction check: find out if we would request too much memory on memory blocks which are based on kernel_accel

    u64 size_pws      = 4;
    u64 size_pws_amp  = 4;

    u64 size_pcfg_cells = 4;
    u64 size_pcfg_pool  = 4;
    u64 size_pcfg_wmap  = 4;
    u64 size_pws_comp = 4;
    u64 size_pws_idx  = 4;
    u64 size_pws_sort_idx = 0;
    u64 size_pws_sort_map = 0;
    u64 size_pws_pre  = 4;
    u64 size_pws_base = 4;
    u64 size_tmps     = 4;
    u64 size_hooks    = 4;
    #ifdef WITH_BRAIN
    u64 size_brain_link_in  = 4;
    u64 size_brain_link_out = 4;
    #endif

    // Every attack allocates the parts of the pcfg pool, because they are kernel arguments whichever
    // attack runs, so an attack that has no pool still needs an answer here. The device engine
    // settled its own above, where the kernel was built against it, and that answer is the one to
    // keep.

    if (user_options_extra->attack_kern != ATTACK_KERN_PCFG)
    {
      device_param->size_pcfg_pool_part = size_pcfg_pool;
      device_param->pcfg_pool_parts     = 1;
    }

    const u64 size_device_extra1234 = size_extra_buffer1 + size_extra_buffer2 + size_extra_buffer3 + size_extra_buffer4;

    // Still not 100% sure about the 64MiB here

    // The 64 MiB is headroom for the compute APIs disagreeing with themselves about how much memory a
    // device really has. That inaccuracy belongs to the physical device, so it is taken once and then
    // shared, rather than charged in full to every clone sitting on the same device. Eleven clones
    // charging 64 MiB each reserved 704 MiB of margin for one device's worth of uncertainty.

    const u64 size_device_extra_all = MAX ((64ULL * 1024 * 1024), size_device_extra1234);

    const u64 size_device_extra = MAX (size_device_extra1234, size_device_extra_all / backend_device_sharers (backend_ctx, device_param));

    // The GPU private aperture on AMD is 4 GiB, on every generation from GCN on. Devices from other
    // vendors have no comparable wall, so they are given a bound the scratch check below can never
    // reach rather than a special case of their own.

    const bool device_is_amd = (device_param->is_hip == true) || ((device_param->is_opencl == true) && (device_param->opencl_device_type & CL_DEVICE_TYPE_GPU) && (device_param->opencl_device_vendor_id == VENDOR_ID_AMD));

    const u64 private_aperture = (device_is_amd == true) ? (4ULL * 1024 * 1024 * 1024) : (u64) -1;

    // we will first decrease accel and when reached that limit, we will decrease threads
    // when we decrease limit this will restore accel_max

    int memory_limit_hit = 0;

    const u32 kernel_accel_max_sav = kernel_accel_max;
    const u32 kernel_accel_min_sav = kernel_accel_min;

    u64 size_total_last = 0, size_spilling_last = 0, size_tmps_last = 0, size_pws_last = 0;

    // Which check refused, so a failure can name itself instead of being bisected by hand.

    const char *memory_limit_reason = "none";

    // What one candidate costs in the compressed arena. pws_comp is packed, not an array of fixed
    // slots: pw_add () advances the index by the candidate's length rounded up to a multiple of 4, so
    // charging PW_MAX for every work item made the compressed buffer as large as the uncompressed
    // pw_t buffer it feeds, and the compression bought bus time and no memory at all.
    //
    // A candidate above hashconfig->pw_max is rejected before it reaches pw_add (), except under -a 9,
    // where the length policy is BASE_LENGTH_NONE and nothing bounds a base word below PW_MAX. The
    // + 1 is the byte rebuild_pws_compressed_append () adds to each candidate. It is free unless
    // pw_max is itself a multiple of 4, where it costs one word per work item. The MIN leaves a mode
    // that already allows PW_MAX at the stride it had.

    const u32 pw_comp_bound = (user_options_extra_base_length (hashcat_ctx) == BASE_LENGTH_NONE) ? PW_MAX : hashconfig->pw_max;

    const u64 pw_comp_stride = (u64) CEILDIV (MIN (pw_comp_bound + 1, PW_MAX), 4) * 4;

    // Whether the two buffers are staging anything at all. They hold candidates the host built, and a
    // mask attack builds none: the device runs the mask processor from an offset instead, which is what
    // BASE_SOURCE_MASK means and covers -a 3, -a 7 under a pure kernel and -a 12 under a pure kernel
    // whose mask ends in ?w.
    //
    // Nothing on either side of the bus reads them there. run_copy () answers that source with
    // run_kernel_mp () and uploads neither buffer, build_plain () rebuilds the candidate with sp_exec ()
    // rather than reading it back, process_stdout () has its own arm for it, and the producer in
    // dispatch.c never takes a pipeline batch, so pw_batch_reset () does not run either.
    //
    // --slow-candidates is the exception that keeps them, because it builds every candidate on the host
    // whatever the attack mode is. base_source is final by now: user_options_extra_init_late () settles
    // it once the kernel type is known, long before this.

    const bool pws_staging_in_use = (user_options->slow_candidates == true) || (user_options_extra->base_source != BASE_SOURCE_MASK);

    // pws_amp holds the base words the amp kernel expands into pws_buf, so a slow hash has one only
    // because that kernel does. Under --slow-candidates there is no amp kernel: the host builds the
    // finished candidate, and the decompress kernel can write pws_buf directly. Staging it here first
    // made this a second buffer the size of pws_buf, which comes off the accel the device has room for,
    // and one copy of the whole launch per launch.

    const bool pws_amp_in_use = (hashconfig->attack_exec != ATTACK_EXEC_INSIDE_KERNEL) && (user_options->slow_candidates == false);

    // pws_base is the third staging buffer, and the only one nothing in a normal run reads. It keeps
    // the base word each slow candidate came from so --debug-mode can report it, and it is charged to
    // the host budget twice, once per pipeline slot, which is budget kernel_accel is sized against.

    const bool pws_base_in_use = (user_options->slow_candidates == true) && (debugfile_wants_base (hashcat_ctx) == true);

    // pws_pre is the staging buffer the slow candidate producer fills before it hands a batch over. It
    // is there so the brain can reject candidates once the whole batch has been hashed, which is not
    // known while the batch is being built. Without the brain the drain that follows is an
    // unconditional copy, so fill_slow () adds the candidate to the batch itself and this is one
    // pw_pre_t per work item of host budget, and one copy per candidate, that nothing needs. The two
    // brain link buffers answer the same question: that block of fill_slow () writes one hash per
    // candidate into the out buffer and brain_client_lookup () receives one byte per candidate into the
    // in buffer, so all three are in use together.

    #ifdef WITH_BRAIN
    const bool pws_pre_in_use = (user_options->slow_candidates == true) && (user_options->brain_client == true);
    #else
    const bool pws_pre_in_use = false;
    #endif

    while ((kernel_accel_max >= kernel_accel_min) || (kernel_threads_max >= kernel_threads_min))
    {
      const u64 device_processors = ((hashconfig->opts_type & OPTS_TYPE_MP_MULTI_DISABLE)     ? 1 : device_param->device_processors);
      const u64 kernel_threads    = ((hashconfig->opts_type & OPTS_TYPE_THREAD_MULTI_DISABLE) ? 1 : kernel_threads_max);

      const bool device_is_bridged = bridge_active (hashcat_ctx, device_param->bridge_link_device);

      // How many candidates one launch can hold, which is what every buffer below is sized from.
      //
      // A BRIDGE LAUNCHES ITS OWN WAVE WIDTH TIMES kernel_accel, AND NOTHING MORE. The geometry of the
      // device that GENERATES the candidates says nothing about the unit that consumes them, so its
      // multiprocessor count and thread width have no place here. Sizing the buffers by that geometry
      // anyway asks for device_processors * kernel_threads times the memory a launch can ever use.
      //
      // It is not a harmless over-reserve. The buffers are what kernel_accel_max is searched against,
      // so the over-count lands as a smaller launch: 64 units on one GPU were capped at 14 waves
      // instead of the 32 autotune wanted, and ran 17 percent below the same units given full
      // launches. Worse, the cap comes from a share of the device's memory divided by the number of
      // units, so the launch one unit gets depends on how many OTHER units are present.
      //
      // It has to be the WAVE times the accel and not the accel alone. kernel_accel counts waves, so
      // reading it as a candidate count sizes every buffer by the number of waves in a launch instead
      // of the number of candidates. On a 496 core unit that is 66 candidates' worth of buffer for a
      // launch of 32,736, which the GPU reports as an illegal memory access from inside the init
      // kernel, with nothing to say the size was the problem.

      const u64 bridge_power = (u64) bridge_workitem_multiple (hashcat_ctx, device_param->bridge_link_device);

      const u64 kernel_power_raw = (device_is_bridged == true) ? bridge_power * kernel_accel_max : device_processors * kernel_threads * kernel_accel_max;

      // A kernel built for a vector width handles VECT_SIZE consecutive entries per work item and
      // reads and writes every one of them, while the launch rounds the work item count up. The last
      // work item therefore reaches past the count whenever that is not a multiple of the width.
      // Rounding the count here covers every buffer sized from it, at a cost of at most
      // vector_width - 1 entries each.
      //
      // The width goes through MAX because on a CPU device it is whatever the runtime answered to
      // CL_DEVICE_NATIVE_VECTOR_WIDTH_LONG or _INT, and nothing between that answer and here rejects
      // a zero.

      const u64 vector_width = MAX (device_param->vector_width, 1);

      const u64 kernel_power_max = CEILDIV (kernel_power_raw, vector_width) * vector_width;

      // size_spilling
      //
      // This reserves room for the private memory a kernel spills to global memory under register
      // pressure. A bridge has no such kernel: it replaces the loop kernel, which is the hot one, and
      // what remains runs once per batch and does almost nothing. The reserve still has to be paid per
      // work item, and a CPU runtime asks for far more of it than a GPU does.
      //
      // Measured 2026-08-31 rather than estimated: a discrete GPU reports 272 to 288 bytes for -m 0
      // and 1408 at the top of the range across every shipped module, Intel's CPU runtime reports
      // 4864 for the same kernel and 10112 for argon2, and PoCL reports 0 for everything. The figure
      // is not comparable between a CPU and a GPU runtime, which is why the spill-heavy thread guard
      // above only looks at it on a GPU.

      // The runtime does not size its spill scratch from the grid we ask for. It sizes it for the work
      // items the device can keep resident at once and reuses that across the launch, so charging for
      // every work item of the launch over-reserves by the launch-to-residency ratio.
      //
      // Measured on a 4090 running PKZIP: driver scratch was 14,776 MiB at accel 298 and 14,778 MiB at
      // accel 6, flat across a fifty-fold change in launch size, and within 1.5% of the residency
      // figure both times. scrypt's own memory model reaches the same conclusion independently, from
      // its own testing - see the comment above spill_mem in scrypt_common.c.
      //
      // Only CUDA and HIP report threads per processor. Everywhere else the widest workgroup is the
      // closest bound available, which is the figure scrypt uses for the same purpose.

      const u64 device_residency = (device_param->device_processor_threads > 0)
                                 ? (u64) device_param->device_processors * device_param->device_processor_threads
                                 : (u64) device_param->device_processors * device_param->device_maxworkgroup_size;

      const u64 spill_workitems = MIN (kernel_power_max, device_residency);

      const u64 size_spilling = (device_is_bridged == true) ? 0 : spill_workitems * local_size_bytes;

      // size_pws

      size_pws = kernel_power_max * sizeof (pw_t);

      size_pws_amp = (pws_amp_in_use == true) ? size_pws : 1;

      // size_pcfg_cells, size_pcfg_pool
      //
      // One cell per work item, written next to pws_buf every launch. The pool is whatever the feed
      // built and is the same for every device, so it is uploaded once and never touched again.

      if (user_options_extra->attack_kern == ATTACK_KERN_PCFG)
      {
        size_pcfg_cells = kernel_power_max * sizeof (pcfg_cell_t);
        size_pcfg_pool  = hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE].dev_pool_size;
        // and the wave map, only when there is a layout to put in it. It is 96 bytes for every base
        // word the launch can hold, which comes off the accel the device has room for, so a run with
        // the layout off must not pay for it.

        const char *env = getenv ("PCFG_BLOCK");

        const int block = (env != NULL) ? atoi (env) : PCFG_DEV_BLOCK;

        if (block > 0) size_pcfg_wmap = kernel_power_max * PCFG_DEV_WMAP * sizeof (u32);
      }

      // size_pws_comp
      //
      // The tail is one whole PW_MAX, because fill_generic () has the feed write into the arena at the
      // current offset before the length is known and pw_transform_apply () may still grow what it
      // finds there. Both write at the offset one past the last accepted candidate, which is the same
      // reason size_pws_idx below holds kernel_power_max + 1 entries.

      size_pws_comp = (pws_staging_in_use == true) ? (kernel_power_max * pw_comp_stride) + PW_MAX : 4;

      // size_pws_idx
      //
      // One entry rather than 4 bytes where nothing stages, so pws_idx[0] stays a whole pw_idx_t. That
      // is the one element pw_batch_reset () writes, and it writes it before any producer runs, so a
      // mask attack routed through the pipeline later would find room rather than a short buffer.

      size_pws_idx = (pws_staging_in_use == true) ? (kernel_power_max + 1) * sizeof (pw_idx_t) : sizeof (pw_idx_t);

      // size_pws_sort_idx, size_pws_sort_map
      //
      // The length sort places the index into a scratch copy and notes one feed position per work item
      // beside it. Both belong to the launch rather than to a pipeline slot, so there is one of each
      // however many slots the pipeline has. A run that does not sort allocates neither.

      if (length_sort_possible (hashcat_ctx) == true)
      {
        size_pws_sort_idx = size_pws_idx;
        size_pws_sort_map = kernel_power_max * sizeof (u32);
      }

      // size_tmps

      size_tmps = kernel_power_max * hashconfig->tmp_size;

      // size_hooks

      size_hooks = kernel_power_max * hashconfig->hook_size;

      #ifdef WITH_BRAIN
      // size_brains

      if (pws_pre_in_use == true)
      {
        size_brain_link_in  = kernel_power_max * 1;
        size_brain_link_out = kernel_power_max * 8;
      }
      #endif

      // size_pws_pre

      if (pws_pre_in_use == true) size_pws_pre = kernel_power_max * sizeof (pw_pre_t);

      // size_pws_base

      if (pws_base_in_use == true) size_pws_base = kernel_power_max * sizeof (pw_pre_t);

      // now check if all device-memory sizes which depend on the kernel_accel_max amplifier are within its boundaries
      // if not, decrease amplifier and try again

      memory_limit_hit = 0;

      // sometimes device_available_mem and device_maxmem_alloc reported back from the opencl runtime are a bit inaccurate.
      // let's add some extra space just to be sure.
      // now depends on the kernel-accel value (where scrypt and similar benefits), but also hard minimum 64mb and maximum 1024mb limit
      // let's see if we still need this now that we have low-level API to report free memory
      // we don't want these get too big. if a plugin requires really a lot of memory, the extra buffer should be used instead.

      if (size_pws   > device_param->device_maxmem_alloc / 4) { memory_limit_hit = 1; memory_limit_reason = "size_pws vs maxmem_alloc/4"; }
      if (size_tmps  > device_param->device_maxmem_alloc / 4) { memory_limit_hit = 1; memory_limit_reason = "size_tmps vs maxmem_alloc/4"; }
      if (size_hooks > device_param->device_maxmem_alloc / 4) { memory_limit_hit = 1; memory_limit_reason = "size_hooks vs maxmem_alloc/4"; }

      // AMD backs spilled private memory with a scratch buffer that has to live inside the private
      // aperture. A dispatch asking for more is rejected with HSA_STATUS_ERROR_OUT_OF_RESOURCES, and
      // the queue is dead from that point on, so every later call on the device fails as well and none
      // of the messages name the private segment as the cause.
      //
      // The reserve is not sized by the launch. Scratch only has to hold the work items the device keeps
      // resident at once, so a launch larger than that does not enlarge it, and size_spilling above,
      // charged per work item of the whole launch, is the wrong figure to compare against the aperture.
      //
      // PKZIP is what this catches. Its kernels keep a 64 KiB inflate window plus the huffman tables in
      // private memory, 77,760 bytes per work item, which puts a 35 processor card running 1024 threads
      // over the aperture at anything past a single wave of accel.
      //
      // Only CUDA and HIP report the residency figure, so an AMD device reached through OpenCL keeps
      // the behaviour it has today.

      if (device_param->device_processor_threads > 0)
      {
        const u64 scratch_workitems = MIN (kernel_power_max, (u64) device_param->device_processors * device_param->device_processor_threads);

        const u64 size_scratch = scratch_workitems * local_size_bytes;

        if (size_scratch > private_aperture) { memory_limit_hit = 1; memory_limit_reason = "scratch vs private aperture"; }
      }

      // Apple's OpenCL traps when a kernel runs against much more than 2^31 bytes. Retested on macOS
      // 26.6.2, driver OpenCL 1.2 (Jul 31 2026), W5700X, and the limit is still there in 2026.
      //
      // It is easy to test the wrong thing here. Allocating a single 3584 MB buffer succeeds, and
      // writing and reading its far end from the host succeeds, so allocation and host transfers both
      // look fine well past 2 GiB. The trap comes when a kernel uses the memory: -m 8900 runs at 1024
      // MiB of total extra buffer and dies with "Abort trap: 6" at 2048 MiB, whatever the split.
      //
      // So the limit is on the total a kernel touches, not on one buffer, which is what the original
      // note meant by "affects global memory as well". Do not retire this without running a kernel.

      if ((device_param->opencl_platform_vendor_id == VENDOR_ID_APPLE) && (device_param->is_metal == false))
      {
        const size_t undocumented_single_allocation_apple = 0x7fffffff;

        if (bitmap_ctx->bitmap_size > undocumented_single_allocation_apple) { memory_limit_hit = 1; memory_limit_reason = "bitmap_ctx->bitmap_size exceeds maxmem_alloc"; }
        if (size_bfs > undocumented_single_allocation_apple) { memory_limit_hit = 1; memory_limit_reason = "size_bfs exceeds maxmem_alloc"; }
        if (size_combs > undocumented_single_allocation_apple) { memory_limit_hit = 1; memory_limit_reason = "size_combs exceeds maxmem_alloc"; }
        if (size_combs_c > undocumented_single_allocation_apple) { memory_limit_hit = 1; memory_limit_reason = "size_combs_c exceeds maxmem_alloc"; }
        if (size_digests > undocumented_single_allocation_apple) { memory_limit_hit = 1; memory_limit_reason = "size_digests exceeds maxmem_alloc"; }
        if (size_esalts > undocumented_single_allocation_apple) { memory_limit_hit = 1; memory_limit_reason = "size_esalts exceeds maxmem_alloc"; }
        if (size_hooks > undocumented_single_allocation_apple) { memory_limit_hit = 1; memory_limit_reason = "size_hooks exceeds maxmem_alloc"; }
        if (size_markov_css > undocumented_single_allocation_apple) { memory_limit_hit = 1; memory_limit_reason = "size_markov_css exceeds maxmem_alloc"; }
        if (size_plains > undocumented_single_allocation_apple) { memory_limit_hit = 1; memory_limit_reason = "size_plains exceeds maxmem_alloc"; }
        if (size_pws > undocumented_single_allocation_apple) { memory_limit_hit = 1; memory_limit_reason = "size_pws exceeds maxmem_alloc"; }
        if (size_pws_amp > undocumented_single_allocation_apple) { memory_limit_hit = 1; memory_limit_reason = "size_pws_amp exceeds maxmem_alloc"; }
        if (size_pws_comp > undocumented_single_allocation_apple) { memory_limit_hit = 1; memory_limit_reason = "size_pws_comp exceeds maxmem_alloc"; }
        if (size_pws_idx > undocumented_single_allocation_apple) { memory_limit_hit = 1; memory_limit_reason = "size_pws_idx exceeds maxmem_alloc"; }
        if (size_results > undocumented_single_allocation_apple) { memory_limit_hit = 1; memory_limit_reason = "size_results exceeds maxmem_alloc"; }
        if (size_root_css > undocumented_single_allocation_apple) { memory_limit_hit = 1; memory_limit_reason = "size_root_css exceeds maxmem_alloc"; }
        if (size_rules > undocumented_single_allocation_apple) { memory_limit_hit = 1; memory_limit_reason = "size_rules exceeds maxmem_alloc"; }
        if (size_rules_c > undocumented_single_allocation_apple) { memory_limit_hit = 1; memory_limit_reason = "size_rules_c exceeds maxmem_alloc"; }
        if (size_salts > undocumented_single_allocation_apple) { memory_limit_hit = 1; memory_limit_reason = "size_salts exceeds maxmem_alloc"; }
        if (size_extra_buffer1 > undocumented_single_allocation_apple) { memory_limit_hit = 1; memory_limit_reason = "size_extra_buffer1 exceeds maxmem_alloc"; }
        if (size_extra_buffer2 > undocumented_single_allocation_apple) { memory_limit_hit = 1; memory_limit_reason = "size_extra_buffer2 exceeds maxmem_alloc"; }
        if (size_extra_buffer3 > undocumented_single_allocation_apple) { memory_limit_hit = 1; memory_limit_reason = "size_extra_buffer3 exceeds maxmem_alloc"; }
        if (size_extra_buffer4 > undocumented_single_allocation_apple) { memory_limit_hit = 1; memory_limit_reason = "size_extra_buffer4 exceeds maxmem_alloc"; }
        if (size_shown > undocumented_single_allocation_apple) { memory_limit_hit = 1; memory_limit_reason = "size_shown exceeds maxmem_alloc"; }
        if (size_sweep > undocumented_single_allocation_apple) { memory_limit_hit = 1; memory_limit_reason = "size_sweep exceeds maxmem_alloc"; }
        if (size_tm > undocumented_single_allocation_apple) { memory_limit_hit = 1; memory_limit_reason = "size_tm exceeds maxmem_alloc"; }
        if (size_tmps > undocumented_single_allocation_apple) { memory_limit_hit = 1; memory_limit_reason = "size_tmps exceeds maxmem_alloc"; }
        if (size_st_digests > undocumented_single_allocation_apple) { memory_limit_hit = 1; memory_limit_reason = "size_st_digests exceeds maxmem_alloc"; }
        if (size_st_salts > undocumented_single_allocation_apple) { memory_limit_hit = 1; memory_limit_reason = "size_st_salts exceeds maxmem_alloc"; }
        if (size_st_esalts > undocumented_single_allocation_apple) { memory_limit_hit = 1; memory_limit_reason = "size_st_esalts exceeds maxmem_alloc"; }
        if (size_kernel_params > undocumented_single_allocation_apple) { memory_limit_hit = 1; memory_limit_reason = "size_kernel_params exceeds maxmem_alloc"; }
      }

      const u64 size_total
        = bitmap_ctx->bitmap_size
        + bitmap_ctx->bitmap_size
        + bitmap_ctx->bitmap_size
        + bitmap_ctx->bitmap_size
        + bitmap_ctx->bitmap_size
        + bitmap_ctx->bitmap_size
        + bitmap_ctx->bitmap_size
        + bitmap_ctx->bitmap_size
        + size_bfs
        + size_combs
        + size_combs_c
        + size_digests
        + size_esalts
        + size_hooks
        + size_markov_css
        + size_plains
        + size_pws
        + size_pws_amp
        + size_pcfg_cells
        + size_pcfg_pool
        + size_pcfg_wmap
        + size_pws_comp
        + size_pws_idx
        + size_results
        + size_root_css
        + size_rules
        + size_rules_c
        + size_salts
        + size_device_extra
        + size_shown
        + size_sweep
        + size_tm
        + size_tmps
        + size_st_digests
        + size_st_salts
        + size_st_esalts
        + size_kernel_params
        + size_spilling;

      const u64 size_host_extra = BACKEND_HOST_MEM_RESERVE / backend_ctx->backend_devices_active;

      // the staging buffers are allocated once per pipeline slot, because the next batch is built
      // while the current one runs

      const u64 size_total_host
        = (size_pws_comp * PW_PIPE_SLOTS)
        + (size_pws_idx  * PW_PIPE_SLOTS)
        + size_hooks
        #ifdef WITH_BRAIN
        + size_brain_link_in
        + size_brain_link_out
        #endif
        + size_pws_pre
        + size_pws_sort_idx
        + size_pws_sort_map
        + (size_pws_base * PW_PIPE_SLOTS)
        + (size_pcfg_cells * PW_PIPE_SLOTS)
        + (size_pcfg_wmap * PW_PIPE_SLOTS)
        + size_host_extra;

      if (size_total_host > accel_limit_host) { memory_limit_hit = 1; memory_limit_reason = "size_total_host vs accel_limit_host"; }

      // On a unified-memory device the device buffers and the host buffers are the same RAM, so they
      // are charged together. Everywhere else the device pool is its own.

      const u64 size_total_device_side = (device_param->device_host_unified_memory == 1)
                                       ? size_total + size_total_host
                                       : size_total;

      if (size_total_device_side > device_available_mem_share) { memory_limit_hit = 1; memory_limit_reason = "size_total vs device_available_mem_share"; }

      // keep the last iteration's terms so the failure path can say which one did not fit

      size_total_last    = size_total;
      size_spilling_last = size_spilling;
      size_tmps_last     = size_tmps;
      size_pws_last      = size_pws;

      //printf ("%zu %zu %d %d\n", size_total, device_param->device_available_mem, kernel_accel_max, kernel_threads_max);

      if (memory_limit_hit == 1)
      {
        if (kernel_accel_max > kernel_accel_min)
        {
          kernel_accel_max--;
        }
        else if ((kernel_threads_max > kernel_threads_min) && (kernel_threads_max >= (device_param->device_preferred_wgs_multiple * 2)))
        {
          // Fewer threads may leave room for the accel this started with, so the accel range is put
          // back the way it was. A pin has to be restored on both sides or the two come apart.

          kernel_threads_max -= device_param->device_preferred_wgs_multiple;

          kernel_accel_min = kernel_accel_min_sav;
          kernel_accel_max = kernel_accel_max_sav;
        }
        else if ((kernel_accel_min > hashconfig->kernel_accel_min) && (user_options->kernel_accel_chgd == false))
        {
          // A tuning database row pins accel by setting the minimum and the maximum to the same value,
          // which leaves the ladder above nothing to walk. Every other way of fitting the launch has
          // been tried by the time we get here, so rather than drop the device, which is what hashcat
          // used to do, the row gives way. A row is one card's answer applied to every card of that
          // vendor, and the device in front of us is the better authority on what it can hold.
          //
          // This comes after the thread ladder on purpose. A pinned accel that fits at a narrower
          // launch is still the accel the row asked for, and honouring the row is worth more than
          // holding on to the thread count.
          //
          // The floor is the MODULE's minimum. The loop's own minimum is the pinned value, and walking
          // below the module's floor takes kernel_power_max to zero, which makes every size zero, which
          // no check can refuse. That reads as a fit and the device runs on nothing.
          //
          // An explicit --kernel-accel is left alone. The user named that number, so a refusal tells
          // them it does not fit, where a silent reduction would not.

          kernel_accel_min--;
          kernel_accel_max = kernel_accel_min;
        }
        else
        {
          break;
        }

        continue;
      }

      size_total_host_all += size_total_host;

      if (memory_debug_enabled () == true)
      {
        const u64 MiB = 1024 * 1024;

        event_log_info (hashcat_ctx, "* Device #%u: memory budget, %u device(s) share this physical device", device_id + 1, device_sharers);
        event_log_info (hashcat_ctx, "  accel %u, threads %u, kernel_power %" PRIu64, kernel_accel_max, (u32) kernel_threads, kernel_power_max);
        const char *mem_source_name[] = { "unknown/guessed", "runtime", "alias", "amd-extension", "hwmon", "probe", "drm-query" };

        event_log_info (hashcat_ctx, "  device_available_mem %" PRIu64 " MiB, share %" PRIu64 " MiB, source %s", device_param->device_available_mem / MiB, device_available_mem_share / MiB, mem_source_name[device_param->device_available_mem_source]);
        event_log_info (hashcat_ctx, "  size_total           %" PRIu64 " MiB", size_total / MiB);
        event_log_info (hashcat_ctx, "    pws                %" PRIu64 " MiB", size_pws / MiB);
        event_log_info (hashcat_ctx, "    pws_amp            %" PRIu64 " MiB", size_pws_amp / MiB);
        event_log_info (hashcat_ctx, "    pws_comp           %" PRIu64 " MiB", size_pws_comp / MiB);
        event_log_info (hashcat_ctx, "    pws_idx            %" PRIu64 " MiB", size_pws_idx / MiB);
        event_log_info (hashcat_ctx, "    tmps               %" PRIu64 " MiB", size_tmps / MiB);
        event_log_info (hashcat_ctx, "    hooks              %" PRIu64 " MiB", size_hooks / MiB);
        event_log_info (hashcat_ctx, "    bitmaps            %" PRIu64 " MiB", (bitmap_ctx->bitmap_size * 8) / MiB);
        event_log_info (hashcat_ctx, "    spilling           %" PRIu64 " MiB (%u bytes per work item over %" PRIu64 " resident)", size_spilling / MiB, local_size_bytes, spill_workitems);
        event_log_info (hashcat_ctx, "    device_extra       %" PRIu64 " MiB (reserve, not allocated)", size_device_extra / MiB);

        // Everything the lines above do not name, so the breakdown always adds up to size_total and a
        // buffer that grows unexpectedly cannot hide in the gap.

        const u64 size_named = (bitmap_ctx->bitmap_size * 8) + size_hooks + size_pws + size_pws_amp
                             + size_pws_comp + size_pws_idx + size_tmps + size_spilling + size_device_extra;

        event_log_info (hashcat_ctx, "    other              %" PRIu64 " MiB", (size_total - size_named) / MiB);
        // free host memory is re-read for every device, so it falls as earlier devices allocate. On a
        // unified memory device that fall is the real wall, because the device buffers come out of the
        // same RAM while device_available_mem above keeps reporting the figure it started with.

        u64 free_mem = 0;

        if (get_free_memory (&free_mem) == false) free_mem = 0;

        event_log_info (hashcat_ctx, "  free host mem now    %" PRIu64 " MiB", free_mem / MiB);
        event_log_info (hashcat_ctx, "  accel_limit_host     %" PRIu64 " MiB", accel_limit_host / MiB);
        event_log_info (hashcat_ctx, "  size_total_host      %" PRIu64 " MiB", size_total_host / MiB);
        event_log_info (hashcat_ctx, "    pws_comp x%d        %" PRIu64 " MiB", PW_PIPE_SLOTS, (size_pws_comp * PW_PIPE_SLOTS) / MiB);
        event_log_info (hashcat_ctx, "    pws_idx  x%d        %" PRIu64 " MiB", PW_PIPE_SLOTS, (size_pws_idx  * PW_PIPE_SLOTS) / MiB);
        event_log_info (hashcat_ctx, "    pws_pre            %" PRIu64 " MiB", size_pws_pre / MiB);
        event_log_info (hashcat_ctx, "    pws_sort           %" PRIu64 " MiB", (size_pws_sort_idx + size_pws_sort_map) / MiB);
        event_log_info (hashcat_ctx, "    pws_base x%d        %" PRIu64 " MiB", PW_PIPE_SLOTS, (size_pws_base * PW_PIPE_SLOTS) / MiB);

        // The two the pcfg feed adds. They are charged in size_total_host above and were the only
        // staging buffers this breakdown did not name, which left the larger half of a pcfg run's host
        // memory with no line of its own to point at.

        if (user_options_extra->attack_kern == ATTACK_KERN_PCFG)
        {
          event_log_info (hashcat_ctx, "    pcfg_cells x%d      %" PRIu64 " MiB", PW_PIPE_SLOTS, (size_pcfg_cells * PW_PIPE_SLOTS) / MiB);
          event_log_info (hashcat_ctx, "    pcfg_wmap  x%d      %" PRIu64 " MiB", PW_PIPE_SLOTS, (size_pcfg_wmap  * PW_PIPE_SLOTS) / MiB);
        }

        event_log_info (hashcat_ctx, "    host_extra         %" PRIu64 " MiB (reserve, not allocated)", size_host_extra / MiB);
        event_log_info (hashcat_ctx, NULL);
      }

      break;
    }

    if (memory_limit_hit == 1)
    {
      event_log_error (hashcat_ctx, "* Device #%u: Not enough allocatable device memory or free host memory for mapping.", device_id + 1);

      // The budget breakdown is only printed when the loop succeeds, which is exactly when it is not
      // needed. Print it here too, so a device that cannot be fitted says what it could not fit.

      if (memory_debug_enabled () == true)
      {
        const u64 MiB = 1024 * 1024;

        event_log_info (hashcat_ctx, "* Device #%u: could not fit, at accel %u threads %u", device_id + 1, kernel_accel_max, kernel_threads_max);
        event_log_info (hashcat_ctx, "  device_available_mem %" PRIu64 " MiB", device_param->device_available_mem / MiB);
        event_log_info (hashcat_ctx, "  size_device_extra    %" PRIu64 " MiB (fixed before this loop, and already allocated)", size_device_extra / MiB);
        event_log_info (hashcat_ctx, "  extra_buffer_size    %" PRIu64 " MiB at the accel it was sized for", device_param->extra_buffer_size / MiB);
        event_log_info (hashcat_ctx, "  accel it was sized for %u", device_param->kernel_accel_max);
        event_log_info (hashcat_ctx, "  last size_total      %" PRIu64 " MiB", size_total_last / MiB);
        event_log_info (hashcat_ctx, "    spilling           %" PRIu64 " MiB (%u bytes per work item)", size_spilling_last / MiB, local_size_bytes);
        event_log_info (hashcat_ctx, "    tmps               %" PRIu64 " MiB", size_tmps_last / MiB);
        event_log_info (hashcat_ctx, "    pws                %" PRIu64 " MiB", size_pws_last / MiB);
        event_log_info (hashcat_ctx, "  refused by           %s", memory_limit_reason);
        event_log_info (hashcat_ctx, "  device_maxmem_alloc  %" PRIu64 " MiB", device_param->device_maxmem_alloc / MiB);
        event_log_info (hashcat_ctx, "  size_extra_buffer1   %" PRIu64 " MiB", size_extra_buffer1 / MiB);
      }

      backend_memory_hit_warnings++;

      device_param->skipped_warning = true;

      // Tell the devices behind this one, on the same physical device, not to bother. See the comment
      // at the top of the loop for why setting them up anyway is actively harmful.

      for (int other_idx = 0; other_idx < backend_ctx->backend_devices_cnt; other_idx++)
      {
        hc_device_param_t *other_param = &backend_ctx->devices_param[other_idx];

        if (other_param->skipped == true) continue;

        if (device_param->is_cuda == true)
        {
          if (other_param->is_cuda == false) continue;
          if (other_param->cuda_device != device_param->cuda_device) continue;
        }
        else if (device_param->is_hip == true)
        {
          if (other_param->is_hip == false) continue;
          if (other_param->hip_device != device_param->hip_device) continue;
        }
        else if (device_param->is_opencl == true)
        {
          if (other_param->is_opencl == false) continue;
          if (other_param->opencl_device != device_param->opencl_device) continue;
        }
        else
        {
          continue;
        }

        other_param->memory_hit_shared = true;
      }

      continue;
    }

    // similar process for association attack
    // there's no need to have a device_power > salts_cnt since salt_pos is set to GID in kernel

    if (user_options->attack_mode == ATTACK_MODE_ASSOCIATION)
    {
      while (kernel_accel_max > kernel_accel_min)
      {
        const u64 kernel_power_max = device_param->device_processors * kernel_accel_max;

        if (kernel_power_max > hashes->salts_cnt)
        {
          kernel_accel_max--;

          continue;
        }

        break;
      }
    }

    device_param->kernel_threads_min = kernel_threads_min;
    device_param->kernel_threads_max = kernel_threads_max;

    // The same rule as everywhere else, and it was the one place that did not follow it. This feeds
    // hardware_power_all until autotune has run, and backend_ctx_devices_update_power () then sums it
    // again from the tuned thread counts, so that it is the same quantity as the numerator of
    // dispatch.c's device_factor.

    const u32 hardware_power_max = bridge_active (hashcat_ctx, device_param->bridge_link_device) ? bridge_workitem_multiple (hashcat_ctx, device_param->bridge_link_device)
                                 : ((hashconfig->opts_type & OPTS_TYPE_MP_MULTI_DISABLE)     ? 1 : device_param->device_processors)
                                 * ((hashconfig->opts_type & OPTS_TYPE_THREAD_MULTI_DISABLE) ? 1 : device_param->kernel_threads_max);

    device_param->kernel_accel_min = kernel_accel_min;
    device_param->kernel_accel_max = kernel_accel_max;

    device_param->size_pws      = size_pws;
    device_param->size_pws_amp  = size_pws_amp;

    device_param->size_pcfg_cells = size_pcfg_cells;
    device_param->size_pcfg_wmap  = size_pcfg_wmap;
    device_param->size_pcfg_pool  = size_pcfg_pool;
    device_param->size_pws_comp = size_pws_comp;
    device_param->size_pws_idx  = size_pws_idx;
    device_param->size_pws_pre  = size_pws_pre;
    device_param->size_pws_base = size_pws_base;
    device_param->size_tmps     = size_tmps;
    device_param->size_hooks    = size_hooks;
    #ifdef WITH_BRAIN
    device_param->size_brain_link_in  = size_brain_link_in;
    device_param->size_brain_link_out = size_brain_link_out;
    #endif

    if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_PWS_BUF],      HC_DEV_BUF_PWS_BUF,      size_pws,      NULL) == -1) return -1;
    if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_PWS_AMP_BUF],  HC_DEV_BUF_PWS_AMP_BUF,  size_pws_amp,  NULL) == -1) return -1;
    if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_PWS_COMP_BUF], HC_DEV_BUF_PWS_COMP_BUF, size_pws_comp, NULL) == -1) return -1;
    if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_PWS_IDX],      HC_DEV_BUF_PWS_IDX,      size_pws_idx,  NULL) == -1) return -1;
    if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_TMPS],         HC_DEV_BUF_TMPS,         size_tmps,     NULL) == -1) return -1;
    if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_HOOKS],        HC_DEV_BUF_HOOKS,        size_hooks,    NULL) == -1) return -1;

    if (run_kernel_bzero (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_PWS_BUF],      device_param->size_pws) == -1) return -1;
    if (run_kernel_bzero (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_PWS_AMP_BUF],  device_param->size_pws_amp) == -1) return -1;
    if (run_kernel_bzero (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_PWS_COMP_BUF], device_param->size_pws_comp) == -1) return -1;
    if (run_kernel_bzero (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_PWS_IDX],      device_param->size_pws_idx) == -1) return -1;
    if (run_kernel_bzero (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_TMPS],         device_param->size_tmps) == -1) return -1;
    if (run_kernel_bzero (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_HOOKS],        device_param->size_hooks) == -1) return -1;

    if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_PCFG_CELLS], HC_DEV_BUF_PCFG_CELLS, size_pcfg_cells, NULL) == -1) return -1;

    // A part may be handed the host's own pointer rather than a copy of the bytes, and only where
    // that does not happen is there anything to send afterwards.

    for (u32 i = 0; i < PCFG_POOL_PARTS; i++)
    {
      const u64 sz = pcfg_pool_part_size (device_param, size_pcfg_pool, i);

      void *host = pcfg_pool_part_host (hashcat_ctx, device_param, i);

      if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_pcfg_pool[i], HC_DEV_BUF_PCFG_POOL, sz, host) == -1) return -1;
    }

    if (hc_dev_mem_alloc (hashcat_ctx, device_param, &device_param->d_buf[HC_DEV_BUF_PCFG_WMAP], HC_DEV_BUF_PCFG_WMAP, size_pcfg_wmap, NULL) == -1) return -1;

    if (run_kernel_bzero (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_PCFG_CELLS], size_pcfg_cells) == -1) return -1;
    if (run_kernel_bzero (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_PCFG_WMAP],  size_pcfg_wmap) == -1) return -1;

    if (user_options_extra->attack_kern == ATTACK_KERN_PCFG)
    {
      for (u32 i = 0; i < device_param->pcfg_pool_parts; i++)
      {
        if (pcfg_pool_part_needs_upload (device_param, i) == false) continue;

        const u64 at = (u64) i * device_param->size_pcfg_pool_part;
        const u64 sz = pcfg_pool_part_size (device_param, size_pcfg_pool, i);

        const u8 *src = ((const u8 *) hashcat_ctx->generic_ctx[GENERIC_ROLE_BASE].dev_pool) + at;

        if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_pcfg_pool[i], 0, src, sz) == -1) return -1;
      }
    }

    /**
     * main host data
     */

    if (hashconfig->bridge_type)
    {
      void *h_tmps = hcmalloc_bridge_aligned (device_param->size_tmps, 64);

      device_param->h_tmps = h_tmps;
    }

    // One set of staging buffers per pipeline slot. The slots are what the buffers belong to, and
    // device_param->pws_comp / pws_idx are only a view of whichever slot is being launched.

    for (int slot_pos = 0; slot_pos < PW_PIPE_SLOTS; slot_pos++)
    {
      pw_batch_t *slot = &device_param->pws_slot[slot_pos];

      slot->pws_comp   = (u32 *)         hcmalloc (size_pws_comp);
      slot->pws_idx    = (pw_idx_t *)    hcmalloc (size_pws_idx);
      slot->pws_base   = (pw_pre_t *)    hcmalloc (size_pws_base);
      slot->pcfg_cells = (pcfg_cell_t *) hcmalloc (size_pcfg_cells);
      slot->pcfg_wmap  = (u32 *)         hcmalloc (size_pcfg_wmap);

      // Page locked later, by backend_session_pin_cells (), once the autotune has settled the size.

      slot->pcfg_cells_pinned = false;
      slot->pcfg_cells_clmem  = NULL;
      slot->pcfg_cells_size   = size_pcfg_cells;

      // Which brain connection this slot talks over, so the batch being prepared and the batch being
      // launched do not share a socket. calc () is what opens and closes them.

      #ifdef WITH_BRAIN
      slot->brain_link = &device_param->brain_link[slot_pos];
      #endif
    }

    device_param->pws_comp     = device_param->pws_slot[0].pws_comp;
    device_param->pws_idx      = device_param->pws_slot[0].pws_idx;
    device_param->pws_base_buf = device_param->pws_slot[0].pws_base;

    if ((size_pws_sort_idx > 0) && (size_pws_sort_map > 0))
    {
      device_param->pws_sort_idx = (pw_idx_t *) hcmalloc (size_pws_sort_idx);
      device_param->pws_sort_map = (u32 *)      hcmalloc (size_pws_sort_map);
    }

    pw_t *combs_buf = (pw_t *) hccalloc (device_param->size_combs_c / sizeof (pw_t), sizeof (pw_t));

    device_param->combs_buf = combs_buf;

    device_param->pcfg_cells_buf = device_param->pws_slot[0].pcfg_cells;

    void *hooks_buf = hcmalloc (size_hooks);

    device_param->hooks_buf = hooks_buf;

    char *scratch_buf = (char *) hcmalloc (HCBUFSIZ_LARGE);

    device_param->scratch_buf = scratch_buf;

    // Launch records for each salt, see launch_salt_t. Only salts that take turns share a loop position,
    // and only a launch that is waited on reads a prediction. A device that tests many salts in one
    // launch has no turns.

    const bool launch_salt_wanted = (salts_in_turn (hashcat_ctx) > 1) && (device_param->salt_sweep == false) && (device_param->launch_param_host != NULL) && (device_param->launch_result_host != NULL);

    device_param->launch_salt = (launch_salt_wanted == true) ? (launch_salt_t *) hccalloc (hashes->salts_cnt * LAUNCH_SALT_KINDS, sizeof (launch_salt_t)) : NULL;

    device_param->launch_salt_cnt = hashes->salts_cnt;

    #ifdef WITH_BRAIN
    u8 *brain_link_in_buf = (u8 *) hcmalloc (size_brain_link_in);

    device_param->brain_link_in_buf = brain_link_in_buf;

    u32 *brain_link_out_buf = (u32 *) hcmalloc (size_brain_link_out);

    device_param->brain_link_out_buf = brain_link_out_buf;
    #endif

    pw_pre_t *pws_pre_buf = (pw_pre_t *) hcmalloc (size_pws_pre);

    device_param->pws_pre_buf = pws_pre_buf;

    /**
     * kernel args
     */

    // CUDA, HIP and OpenCL bind an argument by the address of the handle, so a buffer created after
    // the list was filled in is still the buffer the launch sees. Metal binds the handle itself, so
    // every Metal buffer created since then has to be written into the list again here. Missing one
    // does not fail: run_kernel substitutes a one byte scratch buffer for a NULL argument, and the
    // device engine then built every candidate out of that instead of out of its cells.

    if (device_param->is_cuda == true)
    {
      device_param->kernel_params[ 0] = hc_dev_kern_arg (device_param, HC_DEV_BUF_PWS_BUF);
      device_param->kernel_params[ 4] = hc_dev_kern_arg (device_param, HC_DEV_BUF_TMPS);
      device_param->kernel_params[ 5] = hc_dev_kern_arg (device_param, HC_DEV_BUF_HOOKS);
    }

    if (device_param->is_hip == true)
    {
      device_param->kernel_params[ 0] = hc_dev_kern_arg (device_param, HC_DEV_BUF_PWS_BUF);
      device_param->kernel_params[ 4] = hc_dev_kern_arg (device_param, HC_DEV_BUF_TMPS);
      device_param->kernel_params[ 5] = hc_dev_kern_arg (device_param, HC_DEV_BUF_HOOKS);
    }

    #if defined (__APPLE__)
    if (device_param->is_metal == true)
    {
      device_param->kernel_params[ 0] = hc_dev_kern_arg (device_param, HC_DEV_BUF_PWS_BUF);
      device_param->kernel_params[ 4] = hc_dev_kern_arg (device_param, HC_DEV_BUF_TMPS);
      device_param->kernel_params[ 5] = hc_dev_kern_arg (device_param, HC_DEV_BUF_HOOKS);

      device_param->kernel_params[25] = hc_dev_kern_arg (device_param, HC_DEV_BUF_PCFG_CELLS);
      for (u32 i = 0; i < PCFG_POOL_PARTS; i++) device_param->kernel_params[26 + i] = hc_dev_kern_arg_pool (device_param, i);

      device_param->kernel_params[26 + PCFG_POOL_PARTS] = hc_dev_kern_arg (device_param, HC_DEV_BUF_PCFG_WMAP);
    }
    #endif

    if (device_param->is_opencl == true)
    {
      device_param->kernel_params[ 0] = hc_dev_kern_arg (device_param, HC_DEV_BUF_PWS_BUF);
      device_param->kernel_params[ 4] = hc_dev_kern_arg (device_param, HC_DEV_BUF_TMPS);
      device_param->kernel_params[ 5] = hc_dev_kern_arg (device_param, HC_DEV_BUF_HOOKS);
    }

    if (user_options->slow_candidates == true)
    {
    }
    else
    {
      if (hashconfig->opti_type & OPTI_TYPE_OPTIMIZED_KERNEL)
      {
        // nothing to do
      }
      else
      {
        // -a 3 takes its base words from a mask as well, and it has its own pair of mask processors
        // rather than this one, so the attack kern has to be part of the question here.

        if ((user_options_extra->attack_kern == ATTACK_KERN_COMBI) && (user_options_extra->base_source == BASE_SOURCE_MASK))
        {
          device_param->kernel_params_mp[0] = (hashconfig->attack_exec == ATTACK_EXEC_INSIDE_KERNEL)
                                            ? hc_dev_kern_arg (device_param, HC_DEV_BUF_PWS_BUF)
                                            : hc_dev_kern_arg (device_param, HC_DEV_BUF_PWS_AMP_BUF);

          if (device_param->is_opencl == true)
          {
            if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_MP], 0, sizeof (cl_mem), device_param->kernel_params_mp[0]) == -1) return -1;
          }
        }
      }

      if (user_options->attack_mode == ATTACK_MODE_BF)
      {
        device_param->kernel_params_mp_l[0] = (hashconfig->attack_exec == ATTACK_EXEC_INSIDE_KERNEL)
                                            ? hc_dev_kern_arg (device_param, HC_DEV_BUF_PWS_BUF)
                                            : hc_dev_kern_arg (device_param, HC_DEV_BUF_PWS_AMP_BUF);

        if (device_param->is_opencl == true)
        {
          if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_MP_L], 0, sizeof (cl_mem), device_param->kernel_params_mp_l[0]) == -1) return -1;
        }
      }

      if (hashconfig->attack_exec == ATTACK_EXEC_INSIDE_KERNEL)
      {
        // nothing to do
      }
      else
      {
        device_param->kernel_params_amp[0] = hc_dev_kern_arg (device_param, HC_DEV_BUF_PWS_BUF);
        device_param->kernel_params_amp[1] = hc_dev_kern_arg (device_param, HC_DEV_BUF_PWS_AMP_BUF);

        if (device_param->is_opencl == true)
        {
          if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_AMP], 0, sizeof (cl_mem), device_param->kernel_params_amp[0]) == -1) return -1;
          if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_AMP], 1, sizeof (cl_mem), device_param->kernel_params_amp[1]) == -1) return -1;
        }
      }
    }

    device_param->kernel_params_decompress[0] = hc_dev_kern_arg (device_param, HC_DEV_BUF_PWS_IDX);
    device_param->kernel_params_decompress[1] = hc_dev_kern_arg (device_param, HC_DEV_BUF_PWS_COMP_BUF);
    device_param->kernel_params_decompress[2] = (pws_amp_in_use == true)
                                              ? hc_dev_kern_arg (device_param, HC_DEV_BUF_PWS_AMP_BUF)
                                              : hc_dev_kern_arg (device_param, HC_DEV_BUF_PWS_BUF);

    if (device_param->is_opencl == true)
    {
      if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_DECOMPRESS], 0, sizeof (cl_mem), device_param->kernel_params_decompress[0]) == -1) return -1;
      if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_DECOMPRESS], 1, sizeof (cl_mem), device_param->kernel_params_decompress[1]) == -1) return -1;
      if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_DECOMPRESS], 2, sizeof (cl_mem), device_param->kernel_params_decompress[2]) == -1) return -1;

      // The two front-coded decode kernels share the same three buffers and must be rebound here too: the
      // setup-time binding in backend_session_setup_kernel_types () ran while these pointers were still
      // NULL (the real device buffers are assigned just above). Their scalar args are bound per launch in
      // run_kernel_decompress_fc ().

      if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_DECOMPRESS_FC], 0, sizeof (cl_mem), device_param->kernel_params_decompress[0]) == -1) return -1;
      if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_DECOMPRESS_FC], 1, sizeof (cl_mem), device_param->kernel_params_decompress[1]) == -1) return -1;
      if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_DECOMPRESS_FC], 2, sizeof (cl_mem), device_param->kernel_params_decompress[2]) == -1) return -1;

      if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_DECOMPRESS_FC_CO], 0, sizeof (cl_mem), device_param->kernel_params_decompress[0]) == -1) return -1;
      if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_DECOMPRESS_FC_CO], 1, sizeof (cl_mem), device_param->kernel_params_decompress[1]) == -1) return -1;
      if (hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_DECOMPRESS_FC_CO], 2, sizeof (cl_mem), device_param->kernel_params_decompress[2]) == -1) return -1;
    }

    // context

    if (device_param->is_cuda == true)
    {
      CUcontext cuda_context_popped;

      if (hc_cuCtxPopCurrent (hashcat_ctx, &cuda_context_popped) == -1)
      {
        device_skip (device_param, "cuCtxPopCurrent() failed");

        continue;
      }
    }

    hardware_power_all += hardware_power_max;

    EVENT_DATA (EVENT_BACKEND_DEVICE_INIT_POST, &backend_devices_idx, sizeof (int));
  }

  int rc = 0;

  backend_ctx->memory_hit_warning    = (backend_memory_hit_warnings    == backend_ctx->backend_devices_active);
  backend_ctx->runtime_skip_warning  = (backend_runtime_skip_warnings  == backend_ctx->backend_devices_active);
  backend_ctx->kernel_build_warning  = (backend_kernel_build_warnings  == backend_ctx->backend_devices_active);
  backend_ctx->kernel_create_warning = (backend_kernel_create_warnings == backend_ctx->backend_devices_active);
  backend_ctx->extra_size_warning    = (backend_extra_size_warning     == backend_ctx->backend_devices_active);

  // if all active devices failed, set rc to -1
  // later we prevent hashcat exit if is started in benchmark mode
  if ((backend_ctx->memory_hit_warning    == true) ||
      (backend_ctx->runtime_skip_warning  == true) ||
      (backend_ctx->kernel_build_warning  == true) ||
      (backend_ctx->kernel_create_warning == true) ||
      (backend_ctx->extra_size_warning    == true))
  {
    rc = -1;
  }
  else
  {
    // handle mix of, in case of multiple devices with different warnings
    backend_ctx->mixed_warnings = ((backend_memory_hit_warnings + backend_runtime_skip_warnings + backend_kernel_build_warnings + backend_kernel_create_warnings + backend_extra_size_warning) == backend_ctx->backend_devices_active);

    if (backend_ctx->mixed_warnings) rc = -1;
  }

  if (user_options->benchmark == false)
  {
    if (hardware_power_all == 0) return -1;
  }

  backend_ctx->hardware_power_all = hardware_power_all;

  EVENT_DATA (EVENT_BACKEND_SESSION_HOSTMEM, &size_total_host_all, sizeof (u64));

  return rc;
}

// backend_session_begin () is too early: it sizes the buffer for kernel_power_max, the ceiling, and
// the autotune settles below it, so page locking there would lock what no launch touches and would put
// that figure to pcfg_cells_may_pin (). Runs once per attack, as inner2_loop () does.

void backend_session_pin_cells (hashcat_ctx_t *hashcat_ctx)
{
  backend_ctx_t        *backend_ctx        = hashcat_ctx->backend_ctx;
  user_options_extra_t *user_options_extra = hashcat_ctx->user_options_extra;

  if (backend_ctx->enabled == false) return;

  if (user_options_extra->attack_kern != ATTACK_KERN_PCFG) return;

  for (int backend_devices_idx = 0; backend_devices_idx < backend_ctx->backend_devices_cnt; backend_devices_idx++)
  {
    hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

    if (device_param->skipped == true) continue;
    if (device_param->skipped_warning == true) continue;

    // Every producer path adds with kernel_power as the bound, so pws_cnt never passes it.

    const u64 size_used = (u64) device_param->kernel_power * sizeof (pcfg_cell_t);

    if (size_used == 0) continue;

    const u64 want_pinned = size_used * PW_PIPE_SLOTS;

    const bool may_pin = pcfg_cells_may_pin (hashcat_ctx, device_param, want_pinned);

    if (device_param->is_cuda == true)
    {
      if (hc_cuCtxPushCurrent (hashcat_ctx, device_param->cuda_context) == -1) continue;
    }

    for (int slot_pos = 0; slot_pos < PW_PIPE_SLOTS; slot_pos++)
    {
      pw_batch_t *slot = &device_param->pws_slot[slot_pos];

      const bool big_enough = (slot->pcfg_cells_size >= size_used);

      if ((big_enough == true) && (slot->pcfg_cells_pinned == true)) continue;
      if ((big_enough == true) && (may_pin == false)) continue;

      pcfg_cells_unpin_slot (hashcat_ctx, device_param, slot);

      hcfree (slot->pcfg_cells);

      slot->pcfg_cells = NULL;

      if (may_pin == true) pcfg_cells_pin (hashcat_ctx, device_param, slot, size_used);

      if (slot->pcfg_cells == NULL) slot->pcfg_cells = (pcfg_cell_t *) hcmalloc (size_used);

      slot->pcfg_cells_size = size_used;
    }

    if (device_param->is_cuda == true)
    {
      CUcontext cuda_context_unused;

      hc_cuCtxPopCurrent (hashcat_ctx, &cuda_context_unused);
    }

    // The view the launch reads the cells through, which pointed at the buffer just handed back.

    device_param->pcfg_cells_buf = device_param->pws_slot[0].pcfg_cells;
  }
}

void backend_session_destroy (hashcat_ctx_t *hashcat_ctx)
{
  backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  if (backend_ctx->enabled == false) return;

  for (int backend_devices_idx = 0; backend_devices_idx < backend_ctx->backend_devices_cnt; backend_devices_idx++)
  {
    hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

    // A device that failed its autotune sat out the rest of this session only. It gives back what
    // the session gave it, and the next session, one per hash mode in a benchmark, tunes it again.

    if (device_param->skipped_autotune == true)
    {
      device_param->skipped          = false;
      device_param->skipped_autotune = false;

      if (device_param->is_hip == true)    backend_ctx->hip_devices_active++;
      if (device_param->is_cuda == true)   backend_ctx->cuda_devices_active++;
      if (device_param->is_metal == true)  backend_ctx->metal_devices_active++;
      if (device_param->is_opencl == true) backend_ctx->opencl_devices_active++;

      backend_ctx->backend_devices_active++;
    }

    if (device_param->skipped == true) continue;

    hcfree_bridge_aligned (device_param->h_tmps);

    for (int slot_pos = 0; slot_pos < PW_PIPE_SLOTS; slot_pos++)
    {
      pw_batch_t *slot = &device_param->pws_slot[slot_pos];

      hcfree (slot->pws_comp);
      hcfree (slot->pws_idx);
      hcfree (slot->pws_base);
      hcfree (slot->pcfg_wmap);
      hcfree (slot->runs.buf);

      // A page locked one goes back further down, where its context is current.

      if (slot->pcfg_cells_pinned == false) hcfree (slot->pcfg_cells);
    }

    hcfree (device_param->pws_pre_buf);
    hcfree (device_param->pws_sort_idx);
    hcfree (device_param->pws_sort_map);
    hcfree (device_param->combs_buf);
    hcfree (device_param->hooks_buf);
    hcfree (device_param->scratch_buf);
    hcfree (device_param->launch_salt);

    hcfree (device_param->sweep_buf_host);

    device_param->sweep_buf_host = NULL;

    #ifdef WITH_BRAIN
    hcfree (device_param->brain_link_in_buf);
    hcfree (device_param->brain_link_out_buf);
    #endif

    // at once, because a failed context push below skips the resets at the end, and the next destroy
    // would free it again

    device_param->launch_salt = NULL;

    // CUDA's frees are driver calls against this device, and this is the main thread, which carries
    // no context of its own now that enumeration balances its own stack. Without the push they free
    // the wrong device or nothing at all, and they would not say so: every one of them discards its
    // return.

    if (device_param->is_cuda == true)
    {
      if (hc_cuCtxPushCurrent (hashcat_ctx, device_param->cuda_context) == -1) continue;
    }

    pcfg_cells_unpin (hashcat_ctx, device_param);

    // Every buffer the session allocated, released by slot. This list and the one that allocates
    // them used to be written out per backend, and a buffer that reached one and not the other was a
    // leak with no sign of it.

    for (u32 i = 0; i < HC_DEV_BUF_CNT; i++)
    {
      if (device_param->d_buf_borrowed[i] == true)
      {
        // Constant memory inside the built program rather than an allocation of ours. The unload
        // below releases it. Clear the handle all the same, so no read lands in a module that has
        // been unloaded.

        memset (&device_param->d_buf[i], 0, sizeof (device_param->d_buf[i]));

        continue;
      }

      hc_dev_mem_free (hashcat_ctx, device_param, &device_param->d_buf[i]);
    }

    for (u32 i = 0; i < PCFG_POOL_PARTS; i++)
    {
      hc_dev_mem_free (hashcat_ctx, device_param, &device_param->d_pcfg_pool[i]);
    }

    memset (device_param->d_buf_borrowed, 0, sizeof (device_param->d_buf_borrowed));

    // What is left is the runtime's own objects, and those have no shared shape: a stream, events and
    // the pinned launch memory on CUDA and HIP, a library and a pipeline per kernel on Metal, a program
    // and a kernel object and the mapped launch buffer on OpenCL.

    if (device_param->is_cuda == true)
    {
      hc_cuEventDestroyPtr  (hashcat_ctx, &device_param->cuda_event1);
      hc_cuEventDestroyPtr  (hashcat_ctx, &device_param->cuda_event2);
      hc_cuEventDestroyPtr  (hashcat_ctx, &device_param->cuda_event3);
      hc_cuEventDestroyPtr  (hashcat_ctx, &device_param->cuda_event_done);

      if (device_param->launch_param_host  != NULL) hc_cuMemFreeHost (hashcat_ctx, device_param->launch_param_host);
      if (device_param->launch_result_host != NULL) hc_cuMemFreeHost (hashcat_ctx, device_param->launch_result_host);

      device_param->launch_param_host   = NULL;
      device_param->launch_result_host  = NULL;
      device_param->launch_result_valid = false;

      hc_cuStreamDestroyPtr (hashcat_ctx, &device_param->cuda_stream);

      for (u32 i = 0; i < HC_DEV_PROGRAM_CNT; i++)
      {
        hc_cuModuleUnloadPtr (hashcat_ctx, &device_param->cuda_module[i]);
      }

      memset (device_param->cuda_function, 0, sizeof (device_param->cuda_function));

      //if (device_param->cuda_context)         hc_cuCtxDestroy (hashcat_ctx, device_param->cuda_context);
      //device_param->cuda_context              = NULL;

      // The pop goes into a local. device_param->cuda_context is written by thread_calc () from its
      // own thread, so a second writer here would be two threads racing on hashcat's own handle.

      CUcontext cuda_context_unused;

      hc_cuCtxPopCurrent (hashcat_ctx, &cuda_context_unused);
    }

    if (device_param->is_hip == true)
    {
      hc_hipEventDestroyPtr  (hashcat_ctx, &device_param->hip_event1);
      hc_hipEventDestroyPtr  (hashcat_ctx, &device_param->hip_event2);
      hc_hipEventDestroyPtr  (hashcat_ctx, &device_param->hip_event3);
      hc_hipEventDestroyPtr  (hashcat_ctx, &device_param->hip_event_done);

      if (device_param->launch_param_host  != NULL) hc_hipHostFree (hashcat_ctx, device_param->launch_param_host);
      if (device_param->launch_result_host != NULL) hc_hipHostFree (hashcat_ctx, device_param->launch_result_host);

      device_param->launch_param_host   = NULL;
      device_param->launch_result_host  = NULL;
      device_param->launch_result_valid = false;

      hc_hipStreamDestroyPtr (hashcat_ctx, &device_param->hip_stream);

      for (u32 i = 0; i < HC_DEV_PROGRAM_CNT; i++)
      {
        hc_hipModuleUnloadPtr (hashcat_ctx, &device_param->hip_module[i]);
      }

      memset (device_param->hip_function, 0, sizeof (device_param->hip_function));
    }

    #if defined (__APPLE__)
    if (device_param->is_metal == true)
    {
      for (u32 i = 0; i < HC_DEV_KERN_CNT; i++)
      {
        hc_mtlReleasePipeline (hashcat_ctx, &device_param->metal_pipeline[i]);
        hc_mtlReleaseFunction (hashcat_ctx, &device_param->metal_function[i]);
      }

      for (u32 i = 0; i < HC_DEV_PROGRAM_CNT; i++)
      {
        hc_mtlArchiveRelease (hashcat_ctx, device_param, i);

        hc_mtlReleaseLibrary (hashcat_ctx, &device_param->metal_library[i]);
        hc_mtlReleaseLibrary (hashcat_ctx, &device_param->metal_library_size[i]);

        hcfree (device_param->metal_program_source[i]);
        hcfree (device_param->metal_program_options[i]);
        hcfree (device_param->metal_program_size_kernels[i]);

        device_param->metal_program_source[i]       = NULL;
        device_param->metal_program_options[i]      = NULL;
        device_param->metal_program_size_kernels[i] = NULL;

        device_param->metal_program_opt_size[i] = false;
      }
    }
    #endif // __APPLE__

    if (device_param->is_opencl == true)
    {
      if (device_param->opencl_launch_buf != NULL)
      {
        hc_clEnqueueUnmapMemObject (hashcat_ctx, device_param->opencl_command_queue, device_param->opencl_launch_buf, device_param->launch_result_host, 0, NULL, NULL);

        hc_clReleaseMemObjectPtr (hashcat_ctx, &device_param->opencl_launch_buf);
      }

      device_param->launch_param_host   = NULL;
      device_param->launch_result_host  = NULL;
      device_param->launch_result_valid = false;

      for (u32 i = 0; i < HC_DEV_KERN_CNT; i++)
      {
        hc_clReleaseKernelPtr (hashcat_ctx, &device_param->opencl_kernel[i]);
      }

      for (u32 i = 0; i < HC_DEV_PROGRAM_CNT; i++)
      {
        hc_clReleaseProgramPtr (hashcat_ctx, &device_param->opencl_program[i]);
      }

      //if (device_param->opencl_command_queue) hc_clReleaseCommandQueue (hashcat_ctx, device_param->opencl_command_queue);
      //if (device_param->opencl_context)  hc_clReleaseContext (hashcat_ctx, device_param->opencl_context);

      //device_param->opencl_command_queue = NULL;
      //device_param->opencl_context       = NULL;
    }

    for (int slot_pos = 0; slot_pos < PW_PIPE_SLOTS; slot_pos++)
    {
      pw_batch_t *slot = &device_param->pws_slot[slot_pos];

      slot->pws_comp          = NULL;
      slot->pws_idx           = NULL;
      slot->pws_base          = NULL;
      slot->pcfg_cells        = NULL;
      slot->pcfg_cells_pinned = false;
      slot->pcfg_cells_clmem  = NULL;
      slot->pcfg_cells_size   = 0;
      slot->pcfg_wmap         = NULL;
      slot->runs.buf          = NULL;
      slot->runs.cnt          = 0;
      slot->runs.max          = 0;
    }

    device_param->h_tmps              = NULL;
    device_param->pws_comp            = NULL;
    device_param->pws_idx             = NULL;
    device_param->pws_pre_buf         = NULL;
    device_param->pws_base_buf        = NULL;
    device_param->runs_launch_buf     = NULL;
    device_param->runs_launch_cnt     = 0;
    device_param->pws_sort_idx        = NULL;
    device_param->pws_sort_map        = NULL;
    device_param->pws_sort_cnt        = 0;
    device_param->combs_buf           = NULL;
    device_param->pcfg_cells_buf      = NULL;
    device_param->hooks_buf           = NULL;
    device_param->scratch_buf         = NULL;
    #ifdef WITH_BRAIN
    device_param->brain_link_in_buf   = NULL;
    device_param->brain_link_out_buf  = NULL;
    #endif
  }

  hcfree (backend_ctx->secp256k1_gtable_host);

  backend_ctx->secp256k1_gtable_host = NULL;
}

void backend_session_reset (hashcat_ctx_t *hashcat_ctx)
{
  backend_ctx_t *backend_ctx = hashcat_ctx->backend_ctx;

  if (backend_ctx->enabled == false) return;

  for (int backend_devices_idx = 0; backend_devices_idx < backend_ctx->backend_devices_cnt; backend_devices_idx++)
  {
    hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

    if (device_param->skipped == true) continue;

    device_param->speed_pos = 0;

    memset (device_param->speed_cnt,   0, SPEED_CACHE * sizeof (u64));
    memset (device_param->speed_msec,  0, SPEED_CACHE * sizeof (double));
    memset (device_param->speed_words, 0, SPEED_CACHE * sizeof (double));

    device_param->speed_only_finish = false;

    device_param->exec_pos = 0;

    memset (device_param->exec_msec, 0, EXEC_CACHE * sizeof (double));
    memset (device_param->exec_us_prev_shape, 0, sizeof (device_param->exec_us_prev_shape));

    // a new round tunes its launches again, so the launch records start over as the positions do

    memset (device_param->launch_salt_num, 0, sizeof (device_param->launch_salt_num));
    memset (device_param->launch_salt_il,  0, sizeof (device_param->launch_salt_il));

    device_param->outerloop_msec  = 0;
    device_param->outerloop_pos   = 0;
    device_param->outerloop_left     = 0;
    device_param->outerloop_progress = 0;
    device_param->innerloop_pos   = 0;
    device_param->innerloop_left  = 0;

    // some more resets:

    // pws_comp and pws_idx are staging buffers: the producer writes every entry it is going to hand
    // over and pws_cnt says how many that is, so nothing downstream reads a slot the producer did
    // not fill. Zeroing them costs one full pass over the host staging allocation on every round,
    // which on a large multi-device session is the single biggest memset in the reset path.

    device_param->pws_cnt = 0;

    device_param->words_off        = 0;
    device_param->words_off_launch = 0;
    device_param->runs_launch_cnt  = 0;
    device_param->words_done       = 0;

    #if defined (_WIN)
    device_param->timer_speed.QuadPart = 0;
    #else
    device_param->timer_speed.tv_sec = 0;
    #endif

    device_param->kernel_power   = 0;
    device_param->hardware_power = 0;
  }

  backend_ctx->kernel_power_all   = 0;
  backend_ctx->kernel_power_final = 0;
}

int backend_session_update_combinator (hashcat_ctx_t *hashcat_ctx)
{
  combinator_ctx_t *combinator_ctx = hashcat_ctx->combinator_ctx;
  hashconfig_t     *hashconfig     = hashcat_ctx->hashconfig;
  backend_ctx_t    *backend_ctx    = hashcat_ctx->backend_ctx;
  user_options_t   *user_options   = hashcat_ctx->user_options;

  if (backend_ctx->enabled == false) return 0;

  for (int backend_devices_idx = 0; backend_devices_idx < backend_ctx->backend_devices_cnt; backend_devices_idx++)
  {
    hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

    if (device_param->skipped == true) continue;
    if (device_param->skipped_warning == true) continue;

    // kernel_params

    device_param->kernel_param.combs_mode = combinator_ctx->combs_mode;

    // kernel_params_amp

    if (user_options->slow_candidates == true)
    {
    }
    else
    {
      device_param->kernel_params_amp_buf32[5] = combinator_ctx->combs_mode;

      if (hashconfig->attack_exec == ATTACK_EXEC_OUTSIDE_KERNEL)
      {
        if (device_param->is_opencl == true)
        {
          const int rc_clSetKernelArg = hc_clSetKernelArg (hashcat_ctx, device_param->opencl_kernel[HC_DEV_KERN_AMP], 5, sizeof (cl_uint), device_param->kernel_params_amp[5]);

          if (rc_clSetKernelArg == -1) return -1;
        }
      }
    }
  }

  return 0;
}

// How much of the markov table a mask can actually address. generate_pw () in
// OpenCL/markov_le.cl only ever indexes markov_css_buf[(j * CHARSIZ) + key] for j below the mask
// length, so the rows past that are for positions the mask does not have and copying them is bus
// time per round to no end.
//
// The row at css_cnt - 1 is included because the kernel does read it. It loads the charset for the
// position after the one it just wrote, and on the last position that charset is never used.
//
// The allocation is sp_pw_max_used rows, which sp_tbl_to_css () has already checked css_cnt against,
// so the MIN is there only to keep a transfer inside the buffer whatever a caller passes. A mask
// that spells no position at all, which is what -a 1 arrives as, wants nothing: the host buffer for
// it was never allocated, so the copy has to be skipped rather than issued for zero bytes.

static u64 markov_css_copy_size (const hc_device_param_t *device_param, const u32 css_cnt)
{
  const u64 want = (u64) css_cnt * CHARSIZ * sizeof (cs_t);

  return MIN (want, device_param->size_markov_css);
}

int backend_session_update_mp (hashcat_ctx_t *hashcat_ctx)
{
  mask_ctx_t     *mask_ctx     = hashcat_ctx->mask_ctx;
  backend_ctx_t  *backend_ctx  = hashcat_ctx->backend_ctx;
  user_options_t *user_options = hashcat_ctx->user_options;

  if (backend_ctx->enabled == false) return 0;

  if (user_options->slow_candidates == true) return 0;

  for (int backend_devices_idx = 0; backend_devices_idx < backend_ctx->backend_devices_cnt; backend_devices_idx++)
  {
    hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

    if (device_param->skipped == true) continue;
    if (device_param->skipped_warning == true) continue;

    device_param->kernel_params_mp_buf64[3] = 0;
    device_param->kernel_params_mp_buf64[9] = 0;
    device_param->kernel_params_mp_buf32[4] = mask_ctx->css_cnt;

    const u64 copy_markov_css = markov_css_copy_size (device_param, mask_ctx->css_cnt);

    // This runs on the main thread rather than on a device thread, and the main thread carries no
    // device of its own, so the device has to be made current for the copy.

    if (hc_dev_bind (hashcat_ctx, device_param) == -1) return -1;

    int rc = 0;

    if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_ROOT_CSS_BUF],   0, mask_ctx->root_css_buf,   device_param->size_root_css)   == -1) rc = -1;

    if (copy_markov_css > 0)
    {
      if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_MARKOV_CSS_BUF], 0, mask_ctx->markov_css_buf, copy_markov_css) == -1) rc = -1;
    }

    if (rc == 0)
    {
      if (hc_dev_queue_flush (hashcat_ctx, device_param) == -1) rc = -1;
    }

    if (hc_dev_unbind (hashcat_ctx, device_param) == -1) rc = -1;

    if (rc == -1) return -1;
  }

  return 0;
}

int backend_session_update_mp_rl (hashcat_ctx_t *hashcat_ctx, const u32 css_cnt_l, const u32 css_cnt_r)
{
  mask_ctx_t     *mask_ctx     = hashcat_ctx->mask_ctx;
  backend_ctx_t  *backend_ctx  = hashcat_ctx->backend_ctx;
  user_options_t *user_options = hashcat_ctx->user_options;

  if (backend_ctx->enabled == false) return 0;

  if (user_options->slow_candidates == true) return 0;

  for (int backend_devices_idx = 0; backend_devices_idx < backend_ctx->backend_devices_cnt; backend_devices_idx++)
  {
    hc_device_param_t *device_param = &backend_ctx->devices_param[backend_devices_idx];

    if (device_param->skipped == true) continue;
    if (device_param->skipped_warning == true) continue;

    device_param->kernel_params_mp_l_buf64[ 3] = 0;
    device_param->kernel_params_mp_l_buf64[10] = 0;
    device_param->kernel_params_mp_l_buf32[ 4] = css_cnt_l;
    device_param->kernel_params_mp_l_buf32[ 5] = css_cnt_r;

    device_param->kernel_params_mp_r_buf64[3] = 0;
    device_param->kernel_params_mp_r_buf32[4] = css_cnt_r;

    // mask_ctx->css_cnt rather than css_cnt_l + css_cnt_r. The two differ: the split is taken over the
    // mask length from before mp_css_append_salt () extended it, so the sum can be short of the table
    // the host actually built. Bounding by the larger of the two is what keeps this a transfer size
    // change and nothing else.

    const u64 copy_markov_css = markov_css_copy_size (device_param, mask_ctx->css_cnt);

    // This runs on the main thread rather than on a device thread, and the main thread carries no
    // device of its own, so the device has to be made current for the copy.

    if (hc_dev_bind (hashcat_ctx, device_param) == -1) return -1;

    int rc = 0;

    if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_ROOT_CSS_BUF],   0, mask_ctx->root_css_buf,   device_param->size_root_css)   == -1) rc = -1;

    if (copy_markov_css > 0)
    {
      if (hc_dev_memcpy_h2d (hashcat_ctx, device_param, device_param->d_buf[HC_DEV_BUF_MARKOV_CSS_BUF], 0, mask_ctx->markov_css_buf, copy_markov_css) == -1) rc = -1;
    }

    if (rc == 0)
    {
      if (hc_dev_queue_flush (hashcat_ctx, device_param) == -1) rc = -1;
    }

    if (hc_dev_unbind (hashcat_ctx, device_param) == -1) rc = -1;

    if (rc == -1) return -1;
  }

  return 0;
}

HC_THREAD_FUNC hook12_thread (void *p)
{
  hook_thread_param_t *hook_thread_param = (hook_thread_param_t *) p;

  module_ctx_t *module_ctx = hook_thread_param->module_ctx;
  status_ctx_t *status_ctx = hook_thread_param->status_ctx;

  const u64 tid     = hook_thread_param->tid;
  const u64 tsz     = hook_thread_param->tsz;
  const u64 pws_cnt = hook_thread_param->pws_cnt;

  for (u64 pw_pos = tid; pw_pos < pws_cnt; pw_pos += tsz)
  {
    wait_while_paused (status_ctx);

    // as in hook23_thread (): only a stop passes a candidate over, never a pause

    if (status_ctx->run_thread_level2 == false) continue;

    const u32 salt_pos = (hook_thread_param->salt_per_pw == true) ? (u32) (hook_thread_param->pws_pos + pw_pos) : hook_thread_param->salt_pos;

    module_ctx->module_hook12 (hook_thread_param->device_param, hook_thread_param->hook_extra_param, hook_thread_param->hook_salts_buf, salt_pos, pw_pos);
  }

  return 0;
}

HC_THREAD_FUNC hook23_thread (void *p)
{
  hook_thread_param_t *hook_thread_param = (hook_thread_param_t *) p;

  module_ctx_t *module_ctx = hook_thread_param->module_ctx;
  status_ctx_t *status_ctx = hook_thread_param->status_ctx;

  const u64 tid     = hook_thread_param->tid;
  const u64 tsz     = hook_thread_param->tsz;
  const u64 pws_cnt = hook_thread_param->pws_cnt;

  for (u64 pw_pos = tid; pw_pos < pws_cnt; pw_pos += tsz)
  {
    wait_while_paused (status_ctx);

    // Every stop clears run_thread_level2, and a launch it cleared is not counted as progress. A pause
    // does not clear it, so a pause that lands after the wait above still gets the hook run.

    if (status_ctx->run_thread_level2 == false)
    {
      hook_thread_param->skipped++;

      continue;
    }

    const u32 salt_pos = (hook_thread_param->salt_per_pw == true) ? (u32) (hook_thread_param->pws_pos + pw_pos) : hook_thread_param->salt_pos;

    module_ctx->module_hook23 (hook_thread_param->device_param, hook_thread_param->hook_extra_param, hook_thread_param->hook_salts_buf, salt_pos, pw_pos);
  }

  return 0;
}

// runs the host part of hook23 for one batch of candidates, fanned out over the
// configured hook threads. It returns 1 when a stop made it pass over candidates, which then keep
// whatever their hook entries held before.

static int run_hook23_host (hashcat_ctx_t *hashcat_ctx, hc_device_param_t *device_param, const u32 salt_pos, const u64 pws_cnt)
{
  module_ctx_t   *module_ctx   = hashcat_ctx->module_ctx;
  status_ctx_t   *status_ctx   = hashcat_ctx->status_ctx;
  hashes_t       *hashes       = hashcat_ctx->hashes;
  user_options_t *user_options = hashcat_ctx->user_options;

  const int hook_threads = (int) user_options->hook_threads;

  hook_thread_param_t *hook_threads_param = (hook_thread_param_t *) hcmalloc (hook_threads * sizeof (hook_thread_param_t));
  hc_thread_t         *c_threads          = (hc_thread_t *)         hcmalloc (hook_threads * sizeof (hc_thread_t));

  int hook_threads_live = 0;

  for (int i = 0; i < hook_threads; i++)
  {
    hook_thread_param_t *hook_thread_param = hook_threads_param + i;

    hook_thread_param->tid = i;
    hook_thread_param->tsz = hook_threads;

    hook_thread_param->module_ctx = module_ctx;
    hook_thread_param->status_ctx = status_ctx;

    hook_thread_param->device_param = device_param;

    hook_thread_param->hook_extra_param = module_ctx->hook_extra_params[i];
    hook_thread_param->hook_salts_buf   = hashes->hook_salts_buf;

    hook_thread_param->salt_pos = salt_pos;

    hook_thread_param->salt_per_pw = (user_options->attack_mode == ATTACK_MODE_ASSOCIATION);
    hook_thread_param->pws_pos     = device_param->kernel_param.pws_pos;

    hook_thread_param->pws_cnt = pws_cnt;

    // a failed create must not leave an unset handle for hc_thread_wait () to join

    if ((hook_threads > 1) && (hc_thread_create_ok (c_threads[hook_threads_live], hook23_thread, hook_thread_param) == true))
    {
      hook_threads_live++;
    }
    else
    {
      hook23_thread (hook_thread_param);
    }
  }

  hc_thread_wait (hook_threads_live, c_threads);

  u64 skipped = 0;

  for (int i = 0; i < hook_threads; i++) skipped += hook_threads_param[i].skipped;

  hcfree (c_threads);
  hcfree (hook_threads_param);

  const int rc = (skipped > 0) ? 1 : 0;

  return rc;
}
