/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#ifndef INC_SHARED_H
#define INC_SHARED_H

#ifdef IS_METAL

#define KERN_ATTR_GPU_DECOMPRESS        \
  GLOBAL_AS         pw_idx_t *pws_idx,  \
  GLOBAL_AS         u32      *pws_comp, \
  GLOBAL_AS         pw_t     *pws_buf,  \
  CONSTANT_AS const u64      &gid_max,  \
                    uint3     hc_gid [[ thread_position_in_grid ]]

#define KERN_ATTR_GPU_DECOMPRESS_FC     \
  GLOBAL_AS         pw_idx_t *pws_idx,  \
  GLOBAL_AS         u32      *pws_comp, \
  GLOBAL_AS         pw_t     *pws_buf,  \
  CONSTANT_AS const u64      &gid_max,  \
  CONSTANT_AS const u64      &emit_lo,  \
  CONSTANT_AS const u64      &emit_cnt, \
  CONSTANT_AS const u64      &comp_bytes, \
  CONSTANT_AS const u64      &pw_max,  \
                    uint3     hc_gid [[ thread_position_in_grid ]],        \
                    uint3     hc_lid [[ thread_position_in_threadgroup ]], \
                    uint3     hc_bid [[ threadgroup_position_in_grid ]]

#define KERN_ATTR_GPU_MEMSET            \
  GLOBAL_AS         uint4    *buf,      \
  CONSTANT_AS const u32      &value,    \
  CONSTANT_AS const u64      &gid_max,  \
                    uint3     hc_gid [[ thread_position_in_grid ]]

#define KERN_ATTR_GPU_BZERO             \
  GLOBAL_AS         uint4    *buf,      \
  CONSTANT_AS const u64      &gid_max,  \
                    uint3     hc_gid [[ thread_position_in_grid ]]

#define KERN_ATTR_GPU_ATINIT            \
  GLOBAL_AS         pw_t     *buf,      \
  CONSTANT_AS const u64      &gid_max,  \
                    uint3     hc_gid [[ thread_position_in_grid ]]

#define KERN_ATTR_GPU_UTF8_TO_UTF16     \
  GLOBAL_AS         pw_t     *pws_buf,  \
  CONSTANT_AS const u64      &gid_max,  \
                    uint3     hc_gid [[ thread_position_in_grid ]]

#else // CUDA, HIP, OpenCL

#define KERN_ATTR_GPU_DECOMPRESS        \
  GLOBAL_AS         pw_idx_t *pws_idx,  \
  GLOBAL_AS         u32      *pws_comp, \
  GLOBAL_AS         pw_t     *pws_buf,  \
              const u64       gid_max

#define KERN_ATTR_GPU_DECOMPRESS_FC     \
  GLOBAL_AS         pw_idx_t *pws_idx,  \
  GLOBAL_AS         u32      *pws_comp, \
  GLOBAL_AS         pw_t     *pws_buf,  \
              const u64       gid_max,  \
              const u64       emit_lo,  \
              const u64       emit_cnt, \
              const u64       comp_bytes, \
              const u64       pw_max

#define KERN_ATTR_GPU_MEMSET            \
  GLOBAL_AS         uint4    *buf,      \
              const u32       value,    \
              const u64       gid_max

#define KERN_ATTR_GPU_BZERO             \
  GLOBAL_AS         uint4    *buf,      \
              const u64       gid_max

#define KERN_ATTR_GPU_ATINIT            \
  GLOBAL_AS         pw_t     *buf,      \
              const u64       gid_max

#define KERN_ATTR_GPU_UTF8_TO_UTF16     \
  GLOBAL_AS         pw_t     *pws_buf,  \
              const u64       gid_max

#endif // IS_METAL

DECLSPEC void gpu_decompress_entry (GLOBAL_AS pw_idx_t *pws_idx, GLOBAL_AS u32 *pws_comp, PRIVATE_AS pw_t *buf, const u64 gid);

#endif // INC_SHARED_H
