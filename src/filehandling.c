/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#include "common.h"
#include "types.h"
#include "limits.h"
#include "memory.h"
#include "shared.h"
#include "path.h"
#include "memchr.h"
#include "filehandling.h"
#include "ext_zlib.h"
#include "ext_lzma.h"
#include "ext_zstd.h"

#ifndef HCFILE_BUFFER_SIZE
#define HCFILE_BUFFER_SIZE 256 * 1024
#endif

#ifndef HCFILE_CHUNK_SIZE
#define HCFILE_CHUNK_SIZE 4 * 1024 * 1024
#endif

// A gzip write that is at least as long as zlib's input buffer is compressed straight out of the
// caller's memory. If it then fails, the stream points there until gzclose () finishes it, and
// --stdout frees the memory of a rules batch before it closes the file. A shorter write is copied in
// first. 4 KiB is shorter than the 8 KiB default of every zlib that has such a buffer.

#define HCFILE_GZ_CHUNK_SIZE 4096

// zlib's own handle, and the library it came from. types.h can then name the type without
// including zlib.h, and a read reaches the function pointers without a lookup of its own.

struct gzfile
{
  const hc_zlib_lib_t *z;

  hc_gzfile_t fp;

  // Whether a flush may finish the member. gzbuffer () answers 0 only in the zlib that starts a new
  // member at the next write, and a stub of it in an older one answers -1.

  bool finish_flush;
};

// A reader over a buffer the caller owns. Nothing here copies and nothing here frees the buffer: one
// decompressed archive can back a reader per member, and the archive outlives them all.

struct memfile
{
  const u8 *buf;
  size_t    len;
  size_t    pos;
};

// The first 6 bytes of any .xz file.

static const u8 XZ_SIG[] = { 0xfd, '7', 'z', 'X', 'Z', 0x00 };

// The first 4 bytes of any .zst file, which is HC_ZSTD_MAGIC written little endian.

static const u8 ZSTD_SIG[] = { 0x28, 0xb5, 0x2f, 0xfd };

// Whether these bytes open a .zst file.
//
// A .zst does not have to begin with a compressed frame. It may begin with a skippable frame, which
// carries no compressed data and which every decoder walks straight past, and a file that starts
// with one is still a .zst. pzstd writes exactly that: one skippable frame holding the length of the
// compressed frame that follows it, repeated for every chunk it compressed in parallel. Sixteen
// magic numbers are reserved for skippable frames and a writer picks one of them with the low
// nibble, so the check is on the other 28 bits.
//
// Reading fewer than 4 bytes is not this function's problem: the caller hands over a buffer it has
// already zeroed, and zero bytes match neither magic.

static bool zstd_magic (const u8 *check)
{
  if (memcmp (check, ZSTD_SIG, sizeof (ZSTD_SIG)) == 0) return true;

  if (check[1] != 0x2a) return false;
  if (check[2] != 0x4d) return false;
  if (check[3] != 0x18) return false;

  if ((check[0] >= 0x50) && (check[0] <= 0x5f)) return true;

  return false;
}

// Whether the first bytes of a path may be read to tell its format. A fifo would lose them and a
// terminal would wait for a line, so a path stat () calls anything but a regular file is left alone.
// One that stat () cannot describe is still read, because open () may reach it all the same.

static bool path_sniffable (const char *path)
{
  struct stat s;

  if (stat (path, &s) == -1) return true;

  const bool regular = (S_ISREG (s.st_mode) != 0);

  return regular;
}

// An .xz reader over the descriptor hc_fopen already opened, so there is one handle for the file
// rather than the two the previous reader kept.
//
// out_size is the uncompressed length taken from the stream index, which is what lets hc_fstat ()
// answer for a compressed file. Reading the index needs a liblzma new enough to have the call, so
// out_size_known says whether the answer exists rather than a sentinel standing in for it.

struct xzfile
{
  const hc_lzma_lib_t *lz;

  int   fd;

  hc_lzma_stream strm;

  u8   *inbuf;

  bool  eof_in;
  bool  eof_out;

  // Set where the stream stops decoding, or where the file ends before the stream does. hc_feof ()
  // ends the file there and hc_ferror () reports it, which is what tells a damaged file from one that
  // ended.

  bool  failed;

  u64   out_pos;
  u64   out_size;
  bool  out_size_known;

  // The stream index, kept rather than read once and dropped, because it is the thing that says
  // where the blocks of this file begin and a seek has nowhere to go without it.

  void *index;

  // Reading one block at a time, which is what this file does once it has been restarted somewhere
  // other than its beginning. A block owes nothing to the blocks in front of it, so it decodes on
  // its own, and the index says where the next one starts.

  bool  block_mode;

  hc_lzma_index_iter iter;
  hc_lzma_block      block;
  hc_lzma_filter     filters[HC_LZMA_FILTERS_MAX + 1];

  hc_frame_cb_t frame_cb;

  void *frame_ud;
};

// Whether this liblzma can be asked where the blocks of an .xz are. Everything the block reader
// needs is optional in the loader, so one missing name means an .xz is read from its beginning, the
// way every .xz was read before.

static bool xz_blocks_usable (const hc_lzma_lib_t *lz)
{
  if (lz->lzma_index_iter_init     == NULL) return false;
  if (lz->lzma_index_iter_next     == NULL) return false;
  if (lz->lzma_index_iter_locate   == NULL) return false;
  if (lz->lzma_block_header_decode == NULL) return false;
  if (lz->lzma_block_decoder       == NULL) return false;
  if (lz->lzma_filters_free        == NULL) return false;

  return true;
}

// Read the stream index, which is the map of the file: every block in it, where that block begins on
// disk and how many decompressed bytes come before it. liblzma asks to be seeked rather than reading
// the file itself, which is what LZMA_SEEK_NEEDED means.
//
// The index is handed back rather than consumed here. The uncompressed size hc_fstat () answers with
// is one question to ask it, and where to restart the decoder is the other.

static void *xz_read_index (const hc_lzma_lib_t *lz, const int fd)
{
  if (lz->lzma_file_info_decoder == NULL) return NULL;
  if (lz->lzma_index_uncompressed_size == NULL) return NULL;
  if (lz->lzma_index_end == NULL) return NULL;

  struct stat st;

  if (fstat (fd, &st) == -1) return NULL;

  hc_lzma_stream strm;

  memset (&strm, 0, sizeof (strm));

  void *index = NULL;

  if (lz->lzma_file_info_decoder (&strm, &index, HC_LZMA_MEMLIMIT_NONE, (u64) st.st_size) != HC_LZMA_OK) return NULL;

  u8 buf[HCFILE_BUFFER_SIZE];

  bool ok = false;

  while (true)
  {
    if (strm.avail_in == 0)
    {
      const ssize_t nread = read (fd, buf, sizeof (buf));

      if (nread <= 0) break;

      strm.next_in  = buf;
      strm.avail_in = (size_t) nread;
    }

    const int rc = lz->lzma_code (&strm, HC_LZMA_RUN);

    if (rc == HC_LZMA_STREAM_END)
    {
      ok = true;

      break;
    }

    if (rc == HC_LZMA_SEEK_NEEDED)
    {
      if (lseek (fd, (off_t) strm.seek_pos, SEEK_SET) == (off_t) -1) break;

      strm.avail_in = 0;

      continue;
    }

    if (rc != HC_LZMA_OK) break;
  }

  lz->lzma_end (&strm);

  if (ok == true) return index;

  if (index) lz->lzma_index_end (index, NULL);

  return NULL;
}

// An empty filter chain, which is one holding nothing but its terminator.
//
// liblzma walks a chain to that terminator when it frees one, and an array of zero bytes does not
// have it: the id it would stop at is not zero. Every path that can lead to a free therefore leaves
// the array in this state rather than in that one.

static void xz_filters_reset (xzfile_t *xfp)
{
  memset (xfp->filters, 0, sizeof (xfp->filters));

  xfp->filters[0].id = HC_LZMA_VLI_UNKNOWN;
}

// The filter options liblzma allocated while decoding a block header, given back. One block's worth
// leaks otherwise, and a read that walks a whole file walks every block in it.

static void xz_block_release (xzfile_t *xfp)
{
  // A liblzma without this name never built a chain to free, because nothing here reads a block
  // header without it. Every .xz reaches this on the way to being closed, so the check is not
  // optional.

  if (xfp->lz->lzma_filters_free == NULL) return;

  xfp->lz->lzma_filters_free (xfp->filters, NULL);

  xz_filters_reset (xfp);
}

// Set the reader up on the block the iterator points at, positioned to decode it from its first
// byte.
//
// A block header does not say which integrity check the block carries. That belongs to the stream
// the block sits in, and it is the low 4 bits of the second of the 2 flag bytes in the 12 byte
// header that stream begins with. The index says where that stream begins, so both reads are a seek
// to a known offset.

static bool xz_block_begin (xzfile_t *xfp)
{
  const hc_lzma_lib_t *lz = xfp->lz;

  u8 stream_header[12];

  if (lseek (xfp->fd, (off_t) xfp->iter.stream.compressed_offset, SEEK_SET) == (off_t) -1) return false;

  if (read (xfp->fd, stream_header, sizeof (stream_header)) != (ssize_t) sizeof (stream_header)) return false;

  u8 header[HC_LZMA_BLOCK_HEADER_SIZE_MAX];

  if (lseek (xfp->fd, (off_t) xfp->iter.block.compressed_file_offset, SEEK_SET) == (off_t) -1) return false;

  if (read (xfp->fd, header, 1) != 1) return false;

  // A first byte of zero marks where the blocks end and the index begins, so it is not a block and
  // the index should never have pointed here.

  if (header[0] == 0) return false;

  const u32 header_size = HC_LZMA_BLOCK_HEADER_SIZE (header[0]);

  if (read (xfp->fd, header + 1, header_size - 1) != (ssize_t) (header_size - 1)) return false;

  memset (&xfp->block, 0, sizeof (xfp->block));

  xz_filters_reset (xfp);

  xfp->block.version     = 0;
  xfp->block.check       = stream_header[7] & 0x0f;
  xfp->block.header_size = header_size;
  xfp->block.filters     = xfp->filters;

  if (lz->lzma_block_header_decode (&xfp->block, NULL, header) != HC_LZMA_OK) return false;

  lz->lzma_end (&xfp->strm);

  memset (&xfp->strm, 0, sizeof (xfp->strm));

  if (lz->lzma_block_decoder (&xfp->strm, &xfp->block) != HC_LZMA_OK)
  {
    xz_block_release (xfp);

    return false;
  }

  xfp->eof_in = false;

  return true;
}

// On to the block after this one. Answers false at the last block of the file, which is the end of
// it.

static bool xz_block_next (xzfile_t *xfp)
{
  xz_block_release (xfp);

  if (xfp->lz->lzma_index_iter_next (&xfp->iter, HC_LZMA_INDEX_ITER_BLOCK) != 0) return false;

  const bool rc = xz_block_begin (xfp);

  return rc;
}

// A .zst reader, shaped the same way as the xz one above and over the same descriptor.

struct zstdfile
{
  const hc_zstd_lib_t *z;

  int   fd;

  hc_zstd_dstream_t zds;

  u8   *inbuf;

  hc_zstd_inbuf in;

  bool  eof_in;
  bool  eof_out;

  // Set where the stream stops decoding, or where the file ends inside a frame, as in the xz reader.

  bool  failed;

  // Whether the last ZSTD_decompressStream () answered non-zero, which is a frame not finished yet.
  // The input running out there is a file cut short.

  bool  in_frame;

  u64   out_pos;

  // Where inbuf[0] came from in the file. A frame boundary is found as a position inside that
  // buffer, and what a caller can come back to is a position in the file, so one has to be turned
  // into the other.

  u64   in_base;

  hc_frame_cb_t frame_cb;

  void *frame_ud;
};

static size_t zstd_read (zstdfile_t *zfp, u8 *out, const size_t out_len)
{
  // libzstd leaves a stream that failed undefined until it is reset, which hc_rewind () and
  // hc_frame_restart () do

  if (zfp->failed == true) return 0;

  const hc_zstd_lib_t *z = zfp->z;

  hc_zstd_outbuf outbuf;

  outbuf.dst  = out;
  outbuf.size = out_len;
  outbuf.pos  = 0;

  while (outbuf.pos < out_len)
  {
    if ((zfp->in.pos == zfp->in.size) && (zfp->eof_in == false))
    {
      // Everything already buffered has been handed to the decoder, so the next byte read comes
      // straight after the buffer that is being replaced.

      zfp->in_base += zfp->in.size;

      const ssize_t nread = read (zfp->fd, zfp->inbuf, HCFILE_BUFFER_SIZE);

      if (nread > 0)
      {
        zfp->in.src  = zfp->inbuf;
        zfp->in.size = (size_t) nread;
        zfp->in.pos  = 0;
      }
      else
      {
        zfp->eof_in = true;
      }
    }

    // Nothing buffered and nothing left in the file is the end of it. Several .zst frames written
    // one after another are one file, and libzstd walks from one into the next on its own. A frame
    // still open there is a file cut short, which is a failed read as much as one that does not
    // decode.

    if ((zfp->in.pos == zfp->in.size) && (zfp->eof_in == true))
    {
      if (zfp->in_frame == true) zfp->failed = true;

      zfp->eof_out = true;

      break;
    }

    const size_t rc = z->ZSTD_decompressStream (zfp->zds, &outbuf, &zfp->in);

    // Every later read would decode the same bytes again and return nothing, so a loop that reads
    // until the end would never get there.

    if (z->ZSTD_isError (rc) != 0)
    {
      zfp->failed  = true;
      zfp->eof_out = true;

      break;
    }

    zfp->in_frame = (rc != 0);

    // Zero is libzstd saying a frame ended exactly here and nothing of it is still owed. What
    // follows is the first byte of the next frame, and a reader handed that offset decodes from it
    // without having read a byte of what came before.

    if (rc != 0) continue;

    if (zfp->frame_cb == NULL) continue;

    zfp->frame_cb (zfp->frame_ud, zfp->in_base + zfp->in.pos, zfp->out_pos + outbuf.pos);
  }

  zfp->out_pos += outbuf.pos;

  return outbuf.pos;
}

// The one decode loop. hc_fread (), hc_fgetc () and hc_fgets () each used to carry their own copy of
// it, and the only thing that differed was how many bytes they wanted.

static size_t xz_read (xzfile_t *xfp, u8 *out, const size_t out_len)
{
  const hc_lzma_lib_t *lz = xfp->lz;

  xfp->strm.next_out  = out;
  xfp->strm.avail_out = out_len;

  while (xfp->strm.avail_out > 0)
  {
    if ((xfp->strm.avail_in == 0) && (xfp->eof_in == false))
    {
      const ssize_t nread = read (xfp->fd, xfp->inbuf, HCFILE_BUFFER_SIZE);

      if (nread > 0)
      {
        xfp->strm.next_in  = xfp->inbuf;
        xfp->strm.avail_in = (size_t) nread;
      }
      else
      {
        xfp->eof_in = true;
      }
    }

    const int action = (xfp->eof_in == true) ? HC_LZMA_FINISH : HC_LZMA_RUN;

    const int rc = lz->lzma_code (&xfp->strm, action);

    if (rc == HC_LZMA_STREAM_END)
    {
      // Reading the whole file, this is the end of it. Reading it a block at a time, it is only the
      // end of this block, and the index says where the next one starts.

      if (xfp->block_mode == false)
      {
        xfp->eof_out = true;

        break;
      }

      // Moving on means a new decoder, and a new decoder knows nothing of the caller's buffer: the
      // stream it is set up in is zeroed, which takes where to write and how much room is left with
      // it. Both are put back afterwards, on the failing path as well, because the length this
      // function reports is what is left of avail_out and a zero there would claim the whole buffer
      // had been filled.

      u8 *next_out = xfp->strm.next_out;

      const size_t avail_out = xfp->strm.avail_out;

      const bool advanced = xz_block_next (xfp);

      xfp->strm.next_out  = next_out;
      xfp->strm.avail_out = avail_out;

      if (advanced == false)
      {
        xfp->eof_out = true;

        break;
      }

      continue;
    }

    // Anything but HC_LZMA_OK here is a failed read: a stream that does not decode, as in zstd_read (),
    // or a file cut short, which is HC_LZMA_BUF_ERROR once the input has run out.

    if (rc != HC_LZMA_OK)
    {
      xfp->failed  = true;
      xfp->eof_out = true;

      break;
    }
  }

  const size_t produced = out_len - xfp->strm.avail_out;

  xfp->out_pos += produced;

  return produced;
}

#if defined (__CYGWIN__)
// workaround for zlib with cygwin build
int _wopen (const char *path, int oflag, ...)
{
  va_list ap;
  va_start (ap, oflag);
  int r = open (path, oflag, ap);
  va_end (ap);
  return r;
}
#endif

// Every descriptor hashcat opens is closed in any process it starts.
//
// hashcat starts child processes: the Python bridge runs one interpreter per CPU thread. Without this
// each of those inherited every file hashcat had open at the time, which on a 28 unit run meant 29
// holders of the wordlist and of the hash file, and on a brain client run handed every worker the brain
// socket. A child has no business with any of them.
//
// Win32 spells the same thing _O_NOINHERIT, and its open () is the CRT's _open (), which marks the
// underlying handle non-inheritable. Cygwin has the POSIX name and is caught by the first arm.

#if defined (O_CLOEXEC)
#define HC_O_NOINHERIT O_CLOEXEC
#elif defined (_O_NOINHERIT)
#define HC_O_NOINHERIT _O_NOINHERIT
#else
#define HC_O_NOINHERIT 0
#endif

// Set when an open failed for a reason errno has no number for. Thread local, because two devices
// can be opening their own files at the same time and each has to read back its own reason.

static __thread char fopen_err_buf[512];

static __thread bool fopen_err_set = false;

static void fopen_codec_missing (const char *format, const char *detail, const char *hint)
{
  snprintf (fopen_err_buf, sizeof (fopen_err_buf), "%s support is unavailable: %s. To fix this, %s", format, detail, hint);

  fopen_err_set = true;

  // so that a caller still reading errno directly gets something honest rather than whatever the
  // last unrelated system call left behind, which can read as "Success"

  errno = ENOSYS;
}

static void fopen_append_unsupported (const char *format)
{
  snprintf (fopen_err_buf, sizeof (fopen_err_buf), "Cannot append to an existing %s file. Decompress it or choose another file", format);

  fopen_err_set = true;

  errno = ENOSYS;
}

const char *hc_fopen_strerror (void)
{
  if (fopen_err_set == true) return fopen_err_buf;

  const char *msg = strerror (errno);

  return msg;
}

bool hc_fopen (HCFILE *fp, const char *path, const char *mode)
{
  if (fp == NULL || path == NULL || mode == NULL) return false;

  fopen_err_set = false;

  /* cleanup */
  fp->fd       = -1;
  fp->pfp      = NULL;
  fp->gfp      = NULL;
  fp->xfp      = NULL;
  fp->zfp      = NULL;
  fp->mfp      = NULL;
  fp->bom_size = 0;
  fp->path     = NULL;
  fp->mode     = NULL;

  fp->uncompressed_size = 0;

  int oflag = -1;

  int fmode = S_IRUSR|S_IWUSR;

  bool is_read  = false;
  bool is_write = false;

  if (strncmp (mode, "a", 1) == 0)
  {
    oflag = O_WRONLY | O_CREAT | O_APPEND | HC_O_NOINHERIT;

    #if defined (MSDOS) || defined (OS2) || defined (WIN32) || defined (_WIN32) || defined (__CYGWIN__)
    if (strncmp (mode, "ab", 2) == 0) oflag |= O_BINARY;
    #endif
  }
  else if (strncmp (mode, "r", 1) == 0)
  {
    oflag = O_RDONLY | HC_O_NOINHERIT;
    fmode = -1;

    is_read = true;

    #if defined (MSDOS) || defined (OS2) || defined (WIN32) || defined (_WIN32) || defined (__CYGWIN__)
    if (strncmp (mode, "rb", 2) == 0) oflag |= O_BINARY;
    #endif
  }
  else if (strncmp (mode, "w", 1) == 0)
  {
    oflag = O_WRONLY | O_CREAT | O_TRUNC | HC_O_NOINHERIT;

    is_write = true;

    #if defined (MSDOS) || defined (OS2) || defined (WIN32) || defined (_WIN32) || defined (__CYGWIN__)
    if (strncmp (mode, "wb", 2) == 0) oflag |= O_BINARY;
    #endif
  }
  else
  {
    // ADD more strncmp to handle more "mode"
    return false;
  }

  unsigned char check[8] = { 0 };

  bool is_gzip = false;
  bool is_xz   = false;
  bool is_zstd = false;

  // "w" replaces what the file holds, so the old content says nothing about the format to write

  if ((path_sniffable (path) == true) && (is_write == false))
  {
    int fd_tmp = open (path, O_RDONLY | HC_O_NOINHERIT);

    if (fd_tmp != -1)
    {
      lseek (fd_tmp, 0, SEEK_SET);

      if (read (fd_tmp, check, sizeof (check)) > 0)
      {
        if (check[0] == 0x1f && check[1] == 0x8b && check[2] == 0x08) is_gzip = true;
        if (memcmp (check, XZ_SIG, sizeof (XZ_SIG)) == 0)            is_xz   = true;
        if (zstd_magic (check) == true)                              is_zstd = true;

        // compressed files with BOM will be undetected!
        //
        // Only a read skips the BOM. A stream opened to append or write cannot read it back.

        if ((is_read == true) && (is_gzip == false) && (is_xz == false) && (is_zstd == false))
        {
          fp->bom_size = hc_string_bom_size (check);
        }
      }

      close (fd_tmp);
    }
  }

  // There is no xz or zstd encoder here, so every append to such a file would be lost. Only gzip
  // has one, and it appends a new member.

  if ((is_read == false) && (is_xz == true))
  {
    fopen_append_unsupported ("xz");

    return false;
  }

  if ((is_read == false) && (is_zstd == true))
  {
    fopen_append_unsupported ("zstd");

    return false;
  }

  if (fmode == -1)
  {
    fp->fd = open (path, oflag);
  }
  else
  {
    fp->fd = open (path, oflag, fmode);
  }

  if (fp->fd == -1) return false;

  if (is_gzip)
  {
    const hc_zlib_lib_t *z = hc_zlib ();

    if (z == NULL)
    {
      fopen_codec_missing ("gzip", hc_zlib_error (), hc_zlib_hint ());

      close (fp->fd);

      return false;
    }

    gzfile_t *gfp = (gzfile_t *) hccalloc (1, sizeof (*gfp));

    if (gfp == NULL)
    {
      close (fp->fd);

      return false;
    }

    gfp->z = z;

    // zlib opens the file itself. It is not handed fp->fd, because a descriptor does not cross a
    // C runtime boundary on Windows, and hashcat's runtime is not the one zlib1.dll was built with.

    if ((gfp->fp = z->gzopen64 (path, mode)) == NULL)
    {
      hcfree (gfp);

      close (fp->fd);

      return false;
    }

    gfp->finish_flush = (z->gzbuffer != NULL) && (z->gzbuffer (gfp->fp, HCFILE_BUFFER_SIZE) == 0);

    fp->gfp = gfp;
  }
  else if (is_xz)
  {
    const hc_lzma_lib_t *lz = hc_lzma ();

    if (lz == NULL)
    {
      fopen_codec_missing ("xz", hc_lzma_error (), hc_lzma_hint ());

      close (fp->fd);

      return false;
    }

    xzfile_t *xfp = (xzfile_t *) hccalloc (1, sizeof (*xfp));

    if (xfp == NULL)
    {
      close (fp->fd);

      return false;
    }

    xfp->lz = lz;
    xfp->fd = fp->fd;

    xfp->inbuf = (u8 *) hcmalloc (HCFILE_BUFFER_SIZE);

    if (xfp->inbuf == NULL)
    {
      hcfree (xfp);

      close (fp->fd);

      return false;
    }

    // The index is read first, because it lives at the end of the file and the reader has to start
    // at the beginning. A liblzma too old to have the call leaves the size unknown, which is a
    // question hc_fstat () is allowed to decline.

    xz_filters_reset (xfp);

    xfp->index = xz_read_index (lz, fp->fd);

    if (xfp->index != NULL)
    {
      xfp->out_size       = lz->lzma_index_uncompressed_size (xfp->index);
      xfp->out_size_known = true;
    }

    if (lseek (fp->fd, 0, SEEK_SET) == (off_t) -1)
    {
      if (xfp->index) lz->lzma_index_end (xfp->index, NULL);

      hcfree (xfp->inbuf);
      hcfree (xfp);

      close (fp->fd);

      return false;
    }

    if (lz->lzma_stream_decoder (&xfp->strm, HC_LZMA_MEMLIMIT_NONE, HC_LZMA_CONCATENATED) != HC_LZMA_OK)
    {
      if (xfp->index) lz->lzma_index_end (xfp->index, NULL);

      hcfree (xfp->inbuf);
      hcfree (xfp);

      close (fp->fd);

      return false;
    }

    fp->xfp = xfp;
  }
  else if (is_zstd)
  {
    const hc_zstd_lib_t *z = hc_zstd ();

    if (z == NULL)
    {
      fopen_codec_missing ("zstd", hc_zstd_error (), hc_zstd_hint ());

      close (fp->fd);

      return false;
    }

    zstdfile_t *zfp = (zstdfile_t *) hccalloc (1, sizeof (*zfp));

    if (zfp == NULL)
    {
      close (fp->fd);

      return false;
    }

    zfp->z  = z;
    zfp->fd = fp->fd;

    zfp->inbuf = (u8 *) hcmalloc (HCFILE_BUFFER_SIZE);

    if (zfp->inbuf == NULL)
    {
      hcfree (zfp);

      close (fp->fd);

      return false;
    }

    zfp->zds = z->ZSTD_createDStream ();

    if (zfp->zds == NULL)
    {
      hcfree (zfp->inbuf);
      hcfree (zfp);

      close (fp->fd);

      return false;
    }

    if (z->ZSTD_isError (z->ZSTD_initDStream (zfp->zds)))
    {
      z->ZSTD_freeDStream (zfp->zds);

      hcfree (zfp->inbuf);
      hcfree (zfp);

      close (fp->fd);

      return false;
    }

    fp->zfp = zfp;
  }
  else
  {
    if ((fp->pfp = fdopen (fp->fd, mode)) == NULL)
    {
      close (fp->fd);

      fp->fd = -1;

      return false;
    }

    if (fp->bom_size)
    {
      // atm just skip bom
      //
      // The size travels back through the caller's struct, so the compiler cannot see that
      // hc_string_bom_size () never answers more than sizeof (check). Clamping says so here, and
      // keeps the read inside the buffer whatever a later writer puts in the field.

      const size_t bom_size = MIN ((size_t) fp->bom_size, sizeof (check));

      const size_t nread = fread (check, sizeof (char), bom_size, fp->pfp);

      if (nread != bom_size)
      {
        hc_fclose (fp);

        return false;
      }
    }
  }

  fp->path = path;
  fp->mode = mode;

  return true;
}

// A read only file over a buffer that is already in memory.
//
// Nothing is copied and nothing is freed on close, so whatever produced the buffer owns it and has to
// outlive the handle. That is the whole point: one decompressed archive backs a reader per member
// without a copy apiece.

bool hc_fopen_mem (HCFILE *fp, const u8 *buf, const size_t len)
{
  if (fp == NULL) return false;

  fopen_err_set = false;
  if (buf == NULL && len > 0) return false;

  fp->fd       = -1;
  fp->pfp      = NULL;
  fp->gfp      = NULL;
  fp->xfp      = NULL;
  fp->zfp      = NULL;
  fp->mfp      = NULL;
  fp->bom_size = 0;
  fp->path     = NULL;
  fp->mode     = NULL;

  fp->uncompressed_size = (off_t) len;

  memfile_t *mfp = (memfile_t *) hccalloc (1, sizeof (*mfp));

  if (mfp == NULL) return false;

  mfp->buf = buf;
  mfp->len = len;
  mfp->pos = 0;

  fp->mfp  = mfp;
  fp->mode = "rb";

  return true;
}

bool hc_fopen_raw (HCFILE *fp, const char *path, const char *mode)
{
  if (fp == NULL || path == NULL || mode == NULL) return false;

  fopen_err_set = false;

  /* cleanup */
  fp->fd       = -1;
  fp->pfp      = NULL;
  fp->gfp      = NULL;
  fp->xfp      = NULL;
  fp->zfp      = NULL;
  fp->mfp      = NULL;
  fp->bom_size = 0;
  fp->path     = NULL;
  fp->mode     = NULL;

  int oflag = -1;

  int fmode = S_IRUSR|S_IWUSR;

  if (strncmp (mode, "a", 1) == 0 || strncmp (mode, "ab", 2) == 0)
  {
    oflag = O_WRONLY | O_CREAT | O_APPEND | HC_O_NOINHERIT;

    #if defined (MSDOS) || defined (OS2) || defined (WIN32) || defined (_WIN32) || defined (__CYGWIN__)
    if (strncmp (mode, "ab", 2) == 0) oflag |= O_BINARY;
    #endif
  }
  else if (strncmp (mode, "r", 1) == 0 || strncmp (mode, "rb", 2) == 0)
  {
    oflag = O_RDONLY | HC_O_NOINHERIT;
    fmode = -1;

    #if defined (MSDOS) || defined (OS2) || defined (WIN32) || defined (_WIN32) || defined (__CYGWIN__)
    if (strncmp (mode, "rb", 2) == 0) oflag |= O_BINARY;
    #endif
  }
  else if (strncmp (mode, "w", 1) == 0 || strncmp (mode, "wb", 2) == 0)
  {
    oflag = O_WRONLY | O_CREAT | O_TRUNC | HC_O_NOINHERIT;

    #if defined (MSDOS) || defined (OS2) || defined (WIN32) || defined (_WIN32) || defined (__CYGWIN__)
    if (strncmp (mode, "wb", 2) == 0) oflag |= O_BINARY;
    #endif
  }
  else
  {
    // ADD more strncmp to handle more "mode"
    return false;
  }

  if (fmode == -1)
  {
    fp->fd = open (path, oflag);
  }
  else
  {
    fp->fd = open (path, oflag, fmode);
  }

  if (fp->fd == -1) return false;

  if ((fp->pfp = fdopen (fp->fd, mode)) == NULL)
  {
    close (fp->fd);

    fp->fd = -1;

    return false;
  }

  fp->path = path;
  fp->mode = mode;

  return true;
}

size_t hc_fread (void *ptr, size_t size, size_t nmemb, HCFILE *fp)
{
  size_t n = (size_t) -1;

  // The zero check comes first on purpose. Reading nothing is a no-op that never dereferences ptr, so
  // it succeeds even when the caller has no buffer, which is what an empty container looks like after
  // an allocation for zero elements returned NULL. Testing ptr first turned that into a failure return
  // of (size_t) -1, and a caller comparing it against its own count then reported a short read of
  // 18446744073709551600 bytes.

  if (size == 0 || nmemb == 0) return 0;

  if (ptr == NULL || fp == NULL) return n;

  if (fp->mfp)
  {
    memfile_t *mfp = fp->mfp;

    const size_t want = size * nmemb;
    const size_t left = mfp->len - mfp->pos;
    const size_t take = MIN (want, left);

    memcpy (ptr, mfp->buf + mfp->pos, take);

    mfp->pos += take;

    return take / size;
  }

  if (fp->pfp)
  {
    #ifdef _WIN
    u64 len = (u64) size * nmemb;

    #ifndef _WIN64
    /* check 2 GB limit with 32 bit build */
    if (len >= INT32_MAX) return n;
    #endif

    if (len <= HCFILE_CHUNK_SIZE)
    {
      n = fread (ptr, size, nmemb, fp->pfp);
    }
    else
    {
      size_t left = (size_t) len;
      size_t pos = 0;

      /* assume success */
      n = nmemb;

      do
      {
        size_t chunk = (left > HCFILE_CHUNK_SIZE) ? HCFILE_CHUNK_SIZE : left;
        size_t bytes = fread ((unsigned char *) ptr + pos, 1, chunk, fp->pfp);
        pos += bytes;
        left -= bytes;
        if (chunk != bytes)
        {
          /* partial read */
          n = pos / size;
          break;
        }
      } while (left);
    }
    #else
    n = fread (ptr, size, nmemb, fp->pfp);
    #endif
  }
  else if (fp->gfp)
  {
    const size_t want = size * nmemb;

    size_t done = 0;

    while (done < want)
    {
      // gzread takes an unsigned count, so a read larger than that is handed over in pieces

      const size_t left = want - done;

      const unsigned int chunk = (left > 0x40000000) ? 0x40000000 : (unsigned int) left;

      const int got = fp->gfp->z->gzread (fp->gfp->fp, (u8 *) ptr + done, chunk);

      if (got < 0) return (size_t) -1;
      if (got == 0) break;

      done += (size_t) got;
    }

    n = done / size;

    // Double check to make sure that it successfully read 0 bytes instead of erroring
    if (n == 0)
    {
      int errnum = HC_Z_OK;

      fp->gfp->z->gzerror (fp->gfp->fp, &errnum);

      if (errnum != HC_Z_OK)
      {
        return (size_t) -1;
      }
    }

    fp->uncompressed_size += n;
  }
  else if (fp->xfp)
  {
    const size_t want = size * nmemb;

    const size_t produced = xz_read (fp->xfp, (u8 *) ptr, want);

    n = produced / size;
  }
  else if (fp->zfp)
  {
    const size_t want = size * nmemb;

    const size_t produced = zstd_read (fp->zfp, (u8 *) ptr, want);

    fp->uncompressed_size += produced;

    n = produced / size;
  }

  return n;
}

size_t hc_fwrite (const void *ptr, size_t size, size_t nmemb, HCFILE *fp)
{
  size_t n = -1;

  // Ordered the same way and for the same reason as hc_fread above.

  if (size == 0 || nmemb == 0) return 0;

  if (ptr == NULL || fp == NULL) return n;

  if (fp->pfp)
  {
    #ifdef _WIN
    u64 len = (u64) size * nmemb;

    #ifndef _WIN64
    /* check 2 GB limit with 32 bit build */
    if (len >= INT32_MAX)
    {
      return n;
    }
    #endif

    if (len <= HCFILE_CHUNK_SIZE)
    {
      n = fwrite (ptr, size, nmemb, fp->pfp);
    }
    else
    {
      size_t left = (size_t) len;
      size_t pos = 0;

      /* assume success */
      n = nmemb;

      do
      {
        size_t chunk = (left > HCFILE_CHUNK_SIZE) ? HCFILE_CHUNK_SIZE : left;
        size_t bytes = fwrite ((unsigned char *) ptr + pos, 1, chunk, fp->pfp);
        pos += bytes;
        left -= bytes;
        if (chunk != bytes) return -1;
      } while (left);
    }
    #else
    n = fwrite (ptr, size, nmemb, fp->pfp);
    #endif
  }
  else if (fp->gfp)
  {
    const size_t want = size * nmemb;

    size_t done = 0;

    while (done < want)
    {
      const size_t left = want - done;

      const u32 chunk = (u32) MIN (left, (size_t) HCFILE_GZ_CHUNK_SIZE);

      const int got = fp->gfp->z->gzwrite (fp->gfp->fp, (const u8 *) ptr + done, chunk);

      if (got <= 0) break;

      done += (size_t) got;
    }

    n = done / size;
  }

  return n;
}

int hc_fseek (HCFILE *fp, off_t offset, int whence)
{
  int r = -1;

  if (fp == NULL) return r;

  if (fp->pfp)
  {
    r = fseeko (fp->pfp, offset, whence);
  }
  else if (fp->gfp)
  {
    r = (int) fp->gfp->z->gzseek64 (fp->gfp->fp, offset, whence);
  }
  else if ((fp->xfp) || (fp->zfp))
  {
    // A compressed stream has no byte to seek to, so rewinding to the start is the only move that
    // can be answered without decoding everything in between.

    if (offset == 0 && whence == SEEK_SET)
    {
      hc_rewind (fp);

      r = 0;
    }
    else
    {
      r = -1;
    }
  }

  return r;
}

void hc_rewind (HCFILE *fp)
{
  if (fp == NULL) return;

  if (fp->pfp)
  {
    rewind (fp->pfp);
  }
  else if (fp->gfp)
  {
    fp->gfp->z->gzrewind (fp->gfp->fp);
  }
  else if (fp->xfp)
  {
    xzfile_t *xfp = fp->xfp;

    // Back to reading the whole file rather than one block of it, which is what a rewind means for
    // a reader that had been restarted in the middle.

    xz_block_release (xfp);

    xfp->block_mode = false;

    xfp->lz->lzma_end (&xfp->strm);

    memset (&xfp->strm, 0, sizeof (xfp->strm));

    xfp->eof_in  = false;
    xfp->eof_out = false;
    xfp->failed  = false;
    xfp->out_pos = 0;

    if (lseek (xfp->fd, 0, SEEK_SET) == (off_t) -1) return;

    xfp->lz->lzma_stream_decoder (&xfp->strm, HC_LZMA_MEMLIMIT_NONE, HC_LZMA_CONCATENATED);
  }
  else if (fp->zfp)
  {
    zstdfile_t *zfp = fp->zfp;

    if (lseek (zfp->fd, 0, SEEK_SET) == (off_t) -1) return;

    zfp->in.src  = zfp->inbuf;
    zfp->in.size = 0;
    zfp->in.pos  = 0;
    zfp->in_base = 0;

    zfp->eof_in   = false;
    zfp->eof_out  = false;
    zfp->failed   = false;
    zfp->in_frame = false;
    zfp->out_pos  = 0;

    zfp->z->ZSTD_initDStream (zfp->zds);
  }
}

const char *hc_container_name (HCFILE *fp)
{
  if (fp == NULL) return "";

  if (fp->gfp) return "gzip";
  if (fp->xfp) return "xz";
  if (fp->zfp) return "zstd";

  return "";
}

void hc_frame_notify (HCFILE *fp, hc_frame_cb_t cb, void *userdata)
{
  if (fp == NULL) return;

  if (fp->zfp)
  {
    zstdfile_t *zfp = fp->zfp;

    zfp->frame_cb = cb;
    zfp->frame_ud = userdata;

    return;
  }

  if (fp->xfp == NULL) return;

  xzfile_t *xfp = fp->xfp;

  xfp->frame_cb = cb;
  xfp->frame_ud = userdata;

  if (cb == NULL) return;

  if (xfp->index == NULL) return;

  if (xz_blocks_usable (xfp->lz) == false) return;

  // An .xz says where its blocks are in an index at the end of the file, so unlike a .zst there is
  // nothing to decode to find them and nothing to wait for. Every one of them is reported here and
  // now, in file order, which is the order a caller writing them down needs them in.

  const hc_lzma_lib_t *lz = xfp->lz;

  hc_lzma_index_iter iter;

  lz->lzma_index_iter_init (&iter, xfp->index);

  while (lz->lzma_index_iter_next (&iter, HC_LZMA_INDEX_ITER_BLOCK) == 0)
  {
    cb (userdata, iter.block.compressed_file_offset, iter.block.uncompressed_file_offset);
  }
}

// Start reading again at a frame boundary somewhere in the middle of the file.
//
// The decoder is thrown away and made again rather than told to move, because a frame owes nothing
// to the frames before it and a fresh decoder is what a reader that had opened the file here would
// have had. uncomp_off is not used to decode anything. It is what hc_ftell () goes on answering
// with, which would otherwise say that the file had been read from its beginning to here.

bool hc_frame_restart (HCFILE *fp, const u64 comp_off, const u64 uncomp_off)
{
  if (fp == NULL) return false;

  if (fp->xfp)
  {
    xzfile_t *xfp = fp->xfp;

    if (xfp->index == NULL) return false;

    if (xz_blocks_usable (xfp->lz) == false) return false;

    // The index is searched by decompressed offset, because that is the half of a boundary that
    // says which block holds the wanted line. Where that block turns out to begin on disk has to be
    // the offset the caller was given, or the index and the caller are describing different files.

    xz_block_release (xfp);

    // The iterator has to be bound to the index before it can be asked anything, and it is bound
    // again on every seek rather than once, because locating walks it from wherever it was left.

    xfp->lz->lzma_index_iter_init (&xfp->iter, xfp->index);

    if (xfp->lz->lzma_index_iter_locate (&xfp->iter, uncomp_off) != 0) return false;

    if (xfp->iter.block.compressed_file_offset != comp_off) return false;

    if (xz_block_begin (xfp) == false) return false;

    xfp->block_mode = true;
    xfp->eof_out    = false;
    xfp->failed     = false;
    xfp->out_pos    = uncomp_off;

    return true;
  }

  if (fp->zfp == NULL) return false;

  zstdfile_t *zfp = fp->zfp;

  if (lseek (zfp->fd, (off_t) comp_off, SEEK_SET) == (off_t) -1) return false;

  zfp->in.src  = zfp->inbuf;
  zfp->in.size = 0;
  zfp->in.pos  = 0;
  zfp->in_base = comp_off;

  zfp->eof_in   = false;
  zfp->eof_out  = false;
  zfp->failed   = false;
  zfp->in_frame = false;
  zfp->out_pos  = uncomp_off;

  if (zfp->z->ZSTD_isError (zfp->z->ZSTD_initDStream (zfp->zds))) return false;

  return true;
}

int hc_fstat (HCFILE *fp, struct stat *buf)
{
  int r = -1;

  if (fp == NULL || buf == NULL || fp->fd == -1) return r;

  r = fstat (fp->fd, buf);
  if (r != 0) return r;

  if (fp->gfp)
  {
    if (fp->uncompressed_size > 0)
    {
      buf->st_size = fp->uncompressed_size;
    }
  }
  else if (fp->xfp)
  {
    const xzfile_t *xfp = fp->xfp;

    if (xfp->out_size_known == true)
    {
      buf->st_size = (off_t) xfp->out_size;
    }
  }
  else if (fp->zfp)
  {
    // A .zst file carries no index, so there is nothing to read the total from without decoding the
    // whole file. What is known is what has been handed out, which is the answer gzip gives too.

    if (fp->uncompressed_size > 0)
    {
      buf->st_size = fp->uncompressed_size;
    }
  }

  return r;
}

off_t hc_ftell (HCFILE *fp)
{
  off_t n = 0;

  if (fp == NULL) return -1;

  if (fp->pfp)
  {
    n = ftello (fp->pfp);
  }
  else if (fp->gfp)
  {
    n = (off_t) fp->gfp->z->gztell64 (fp->gfp->fp);
  }
  else if (fp->xfp)
  {
    const xzfile_t *xfp = fp->xfp;

    n = (off_t) xfp->out_pos;
  }
  else if (fp->zfp)
  {
    const zstdfile_t *zfp = fp->zfp;

    n = (off_t) zfp->out_pos;
  }

  return n;
}

int hc_fputc (int c, HCFILE *fp)
{
  int r = -1;

  if (fp == NULL) return r;

  if (fp->pfp)
  {
    r = fputc (c, fp->pfp);
  }
  else if (fp->gfp)
  {
    r = fp->gfp->z->gzputc (fp->gfp->fp, c);
  }

  return r;
}

int hc_fgetc (HCFILE *fp)
{
  int r = EOF;

  if (fp == NULL) return r;

  if (fp->mfp)
  {
    memfile_t *mfp = fp->mfp;

    if (mfp->pos >= mfp->len) return EOF;

    r = mfp->buf[mfp->pos];

    mfp->pos++;

    return r;
  }

  if (fp->pfp)
  {
    r = fgetc (fp->pfp);
  }
  else if (fp->gfp)
  {
    r = fp->gfp->z->gzgetc (fp->gfp->fp);
  }
  else if (fp->xfp)
  {
    u8 out;

    if (xz_read (fp->xfp, &out, 1) != 1) return r;

    r = (int) out;
  }
  else if (fp->zfp)
  {
    u8 out;

    if (zstd_read (fp->zfp, &out, 1) != 1) return r;

    r = (int) out;
  }

  return r;
}

char *hc_fgets (char *buf, int len, HCFILE *fp)
{
  char *r = NULL;

  if (fp == NULL || buf == NULL || len <= 0) return r;

  if (fp->mfp)
  {
    memfile_t *mfp = fp->mfp;

    if (mfp->pos >= mfp->len) return NULL;

    // fgets () keeps the newline, terminates, and stops one short of len so the terminator fits

    size_t i = 0;

    while ((i < (size_t) (len - 1)) && (mfp->pos < mfp->len))
    {
      const u8 c = mfp->buf[mfp->pos];

      mfp->pos++;

      buf[i] = (char) c;

      i++;

      if (c == '\n') break;
    }

    buf[i] = 0;

    return buf;
  }

  if (fp->pfp)
  {
    r = fgets (buf, len, fp->pfp);
  }
  else if (fp->gfp)
  {
    r = fp->gfp->z->gzgets (fp->gfp->fp, buf, len);
  }
  else if (fp->xfp)
  {
    u8 *outBuf = (u8 *) buf;

    int outLen = len - 1;

    // One byte at a time, because the line ending is the thing being looked for and a byte past it
    // belongs to the next line. r stays NULL unless a line ending was reached, which is what this
    // reader has always done: a last line with nothing after it is reported as no line at all.

    while (outLen > 0)
    {
      if (xz_read (fp->xfp, outBuf, 1) != 1) break;

      if (*outBuf++ == '\n')
      {
        r = buf;

        break;
      }

      outLen--;
    }

    *outBuf = 0;
  }
  else if (fp->zfp)
  {
    u8 *outBuf = (u8 *) buf;

    int outLen = len - 1;

    while (outLen > 0)
    {
      if (zstd_read (fp->zfp, outBuf, 1) != 1) break;

      if (*outBuf++ == '\n')
      {
        r = buf;

        break;
      }

      outLen--;
    }

    *outBuf = 0;
  }

  return r;
}

// The gzvprintf () of zlib formats into its own buffer, and for a string that does not fit there it
// writes nothing and reports no error. A potfile line can be far longer than that buffer, so the line
// is formatted here and written as data.

static int gz_vprintf (HCFILE *fp, const char *format, va_list ap)
{
  char *buf = NULL;

  const int len = vasprintf (&buf, format, ap);

  if (len < 0) return -1;

  const size_t written = hc_fwrite (buf, 1, (size_t) len, fp);

  hcfree (buf);

  if (written != (size_t) len) return -1;

  return len;
}

int hc_vfprintf (HCFILE *fp, const char *format, va_list ap)
{
  int r = -1;

  if (fp == NULL) return r;

  if (fp->pfp)
  {
    r = vfprintf (fp->pfp, format, ap);
  }
  else if (fp->gfp)
  {
    r = gz_vprintf (fp, format, ap);
  }

  return r;
}

int hc_fprintf (HCFILE *fp, const char *format, ...)
{
  int r = -1;

  if (fp == NULL) return r;

  va_list ap;

  va_start (ap, format);

  if (fp->pfp)
  {
    r = vfprintf (fp->pfp, format, ap);
  }
  else if (fp->gfp)
  {
    r = gz_vprintf (fp, format, ap);
  }

  va_end (ap);

  return r;
}

int hc_fscanf (HCFILE *fp, const char *format, void *ptr)
{
  if (fp == NULL) return -1;

  char buf[HCBUFSIZ_TINY];

  char *b = hc_fgets (buf, HCBUFSIZ_TINY - 1, fp);

  if (b == NULL)
  {
    return -1;
  }

  sscanf (b, format, ptr);

  return 1;
}

int hc_feof (HCFILE *fp)
{
  int r = -1;

  if (fp == NULL) return r;

  if (fp->mfp)
  {
    const memfile_t *mfp = fp->mfp;

    return (mfp->pos >= mfp->len);
  }

  if (fp->pfp)
  {
    r = feof (fp->pfp);
  }
  else if (fp->gfp)
  {
    r = fp->gfp->z->gzeof (fp->gfp->fp);

    // zlib keeps its end of file flag clear after a data error, so a .gz that does not decode would
    // never end for a loop that reads until it does. A file cut short is Z_BUF_ERROR, and gzeof ()
    // ends that one on its own.

    if (r == 0)
    {
      int errnum = HC_Z_OK;

      fp->gfp->z->gzerror (fp->gfp->fp, &errnum);

      if ((errnum != HC_Z_OK) && (errnum != HC_Z_BUF_ERROR)) r = 1;
    }
  }
  else if (fp->xfp)
  {
    const xzfile_t *xfp = fp->xfp;

    // The input running out is not the end of the file. liblzma can still owe output for what it has
    // read, and an .xz cut short shows as one only when xz_read () asks it for more.

    r = (xfp->eof_out == true);
  }
  else if (fp->zfp)
  {
    const zstdfile_t *zfp = fp->zfp;

    if (zfp->eof_out == true) return 1;

    r = ((zfp->eof_in == true) && (zfp->in.pos == zfp->in.size));
  }

  return r;
}

void hc_fflush (HCFILE *fp)
{
  if (fp == NULL) return;

  if (fp->pfp)
  {
    fflush (fp->pfp);
  }
  else if (fp->gfp)
  {
    // A member finished at each flush is complete when the lock is released, so another process
    // appending to the same file cannot split it. zlib starts the next member with the next write. An
    // older zlib could not write again after finishing, so it only syncs.

    const int flush = (fp->gfp->finish_flush == true) ? HC_Z_FINISH : HC_Z_SYNC_FLUSH;

    fp->gfp->z->gzflush (fp->gfp->fp, flush);
  }
}

// Whether a read, a write or a flush on this file has failed. A compressed file that stops decoding
// is a failed read, and so is one that ends inside a gzip member, an xz stream or a zstd frame. A full
// disk usually shows only at the flush, because the writes before it went into a buffer, and the error
// stays set until the file is closed. Returns 0 when there was none.

int hc_ferror (HCFILE *fp)
{
  if (fp == NULL) return -1;

  int r = 0;

  if (fp->pfp)
  {
    r = ferror (fp->pfp);
  }
  else if (fp->gfp)
  {
    int errnum = HC_Z_OK;

    fp->gfp->z->gzerror (fp->gfp->fp, &errnum);

    if (errnum != HC_Z_OK) r = -1;
  }
  else if (fp->xfp)
  {
    if (fp->xfp->failed == true) r = -1;
  }
  else if (fp->zfp)
  {
    if (fp->zfp->failed == true) r = -1;
  }

  return r;
}

// Both return 0 on success and -1 on failure. A write the system has accepted into its cache can
// still fail here, on a network share for example, so a caller that needs the file complete checks.

int hc_fsync (HCFILE *fp)
{
  if (fp == NULL) return -1;

  int r = 0;

  if (fp->pfp)
  {
#if defined (_WIN)
    HANDLE h = (HANDLE) _get_osfhandle (fp->fd);

    if (FlushFileBuffers (h) == 0) r = -1;
#else
    r = fsync (fp->fd);
#endif
  }

  return r;
}

int hc_fclose (HCFILE *fp)
{
  if (fp == NULL) return -1;

  int r = 0;

  if (fp->mfp)
  {
    // the buffer belongs to whoever opened this, so only the handle goes

    hcfree (fp->mfp);
  }
  else if (fp->pfp)
  {
    if (fclose (fp->pfp) == EOF) r = -1;
  }
  else if (fp->gfp)
  {
    if (fp->gfp->z->gzclose (fp->gfp->fp) != 0) r = -1;

    hcfree (fp->gfp);

    // zlib opened its own handle, so this one is still ours to close

    close (fp->fd);
  }
  else if (fp->xfp)
  {
    xzfile_t *xfp = fp->xfp;

    xz_block_release (xfp);

    xfp->lz->lzma_end (&xfp->strm);

    if (xfp->index) xfp->lz->lzma_index_end (xfp->index, NULL);

    hcfree (xfp->inbuf);
    hcfree (xfp);

    close (fp->fd);
  }
  else if (fp->zfp)
  {
    zstdfile_t *zfp = fp->zfp;

    zfp->z->ZSTD_freeDStream (zfp->zds);

    hcfree (zfp->inbuf);
    hcfree (zfp);

    close (fp->fd);
  }

  fp->fd = -1;
  fp->pfp = NULL;
  fp->gfp = NULL;
  fp->xfp = NULL;
  fp->zfp = NULL;
  fp->mfp = NULL;

  fp->path = NULL;
  fp->mode = NULL;

  return r;
}

// Taking the stream's lock once for a line rather than once for every byte. A plain file is what almost
// everything here is, and hc_fgetc () goes through four branches and a library call for each byte, with
// that call taking the lock every time.
//
// The compressed backends keep the general path. gzgetc () does its own buffering, and the xz one
// decodes a byte at a time whatever is asked of it, so there is nothing to hoist out of those.

#if defined (_WIN)
#define hc_flockfile(f)     _lock_file (f)
#define hc_funlockfile(f)   _unlock_file (f)
#define hc_getc_unlocked(f) _getc_nolock (f)
#else
#define hc_flockfile(f)     flockfile (f)
#define hc_funlockfile(f)   funlockfile (f)
#define hc_getc_unlocked(f) getc_unlocked (f)
#endif

// line_sz is the size of line_buf, and the line is terminated inside it. It used to be read as the
// number of characters that may be STORED, and the terminator then went one past that: a line of
// exactly line_sz bytes wrote line_buf[line_sz], one byte off the end of the buffer.
//
// Every one of the twelve callers passes the size of the buffer it allocated, so that is what the
// parameter already meant everywhere it is used, including a 64 byte stack buffer in ext_sysfs_cpu.c.
// A line long enough to reach the limit is one character shorter now and says so, which is what the
// truncation warning is for.

size_t fgetl (HCFILE *fp, char *line_buf, const size_t line_sz)
{
  if (line_sz == 0) return 0;

  const size_t line_max = line_sz - 1;

  int c;

  size_t line_len = 0;

  size_t line_truncated = 0;

  if (fp->pfp)
  {
    hc_flockfile (fp->pfp);

    while ((c = hc_getc_unlocked (fp->pfp)) != EOF)
    {
      if (c == '\n') break;

      if (line_len == line_max)
      {
        line_truncated++;
      }
      else
      {
        line_buf[line_len] = (char) c;

        line_len++;
      }
    }

    hc_funlockfile (fp->pfp);
  }
  else
  {
    while ((c = hc_fgetc (fp)) != EOF)
    {
      if (c == '\n') break;

      if (line_len == line_max)
      {
        line_truncated++;
      }
      else
      {
        line_buf[line_len] = (char) c;

        line_len++;
      }
    }
  }

  if (line_truncated > 0)
  {
    fprintf (stderr, "\nOversized line detected! Truncated %" PRIu64 " bytes\n", (u64) line_truncated);
  }
  else
  {
    while (line_len > 0 && line_buf[line_len - 1] == '\r')
    {
      line_len--;
    }
  }

  line_buf[line_len] = 0;

  return line_len;
}

// How many lines a file holds, which is how many line endings it has plus a last line that has none.
//
// The blocks were always read whole, but the line endings inside them were counted a byte at a time,
// and each step of that loop depended on the one before it so nothing could overlap. Asking hc_memchr
// for one line ending at a time has the same shape: the next scan cannot start until the last one
// answered. Nothing here wants to know where the endings are, only how many there are, so the whole
// block goes through hc_memcount in one pass with no chain to wait on.

u64 count_lines (HCFILE *fp)
{
  u64 cnt = 0;

  char *buf = (char *) hcmalloc (HCBUFSIZ_LARGE + 1);

  hc_memcount_t hc_memcount = hc_memcount_get ();

  bool any  = false;
  char last = '\n';

  while (!hc_feof (fp))
  {
    const size_t nread = hc_fread (buf, sizeof (char), HCBUFSIZ_LARGE, fp);

    // A decode error is reported as (size_t) -1, which is not a length. The scan below would take it
    // as one and walk the whole address space looking for a line ending, and a corrupt .gz is enough
    // to get here. What was counted so far is what the file holds up to the point it stopped
    // decoding, which is the same answer every other reader gives for that file.

    if (nread == (size_t) -1) break;

    if (nread < 1) continue;

    any = true;

    cnt += hc_memcount ((const u8 *) buf, '\n', nread);

    last = buf[nread - 1];
  }

  // A file whose last line has no line ending after it still has that line in it. A file that ends on
  // one does not have an empty line after it.

  if ((any == true) && (last != '\n')) cnt++;

  hcfree (buf);

  return cnt;
}

size_t in_superchop (char *buf)
{
  size_t len = strlen (buf);

  while (len)
  {
    if (buf[len - 1] == '\n')
    {
      len--;

      buf[len] = 0;

      continue;
    }

    if (buf[len - 1] == '\r')
    {
      len--;

      buf[len] = 0;

      continue;
    }

    break;
  }

  return len;
}

size_t superchop_with_length (char *buf, const size_t len)
{
  size_t new_len = len;

  while (new_len)
  {
    if (buf[new_len - 1] == '\n')
    {
      new_len--;

      buf[new_len] = 0;

      continue;
    }

    if (buf[new_len - 1] == '\r')
    {
      new_len--;

      buf[new_len] = 0;

      continue;
    }

    break;
  }

  return new_len;
}

// Whether a path holds one of the compressed formats this file layer decodes.
//
// hc_fopen () decides that by the magic bytes at the front of the file when it opens it, and this
// answers the same question one step earlier for a caller that has to know before it opens
// anything. A compressed file is read a different way from a plain one, and a caller that has to
// arrange for that would otherwise keep a second copy of the magic table and drift from this one.

bool hc_path_is_compressed (const char *path)
{
  u8 check[8] = { 0 };

  const int fd = open (path, O_RDONLY | HC_O_NOINHERIT);

  if (fd == -1) return false;

  const ssize_t nread = read (fd, check, sizeof (check));

  close (fd);

  if (nread < 4) return false;

  if ((check[0] == 0x1f) && (check[1] == 0x8b) && (check[2] == 0x08)) return true;

  if (zstd_magic (check) == true) return true;

  if (nread < (ssize_t) sizeof (XZ_SIG)) return false;

  if (memcmp (check, XZ_SIG, sizeof (XZ_SIG)) == 0) return true;

  return false;
}

// The container a file holds by the tests hc_fopen () makes, on the same zero padded first bytes, and
// for the same paths. Anything else answers "", so a terminal named as an output file is never read.

const char *hc_path_container_name (const char *path)
{
  if (path_sniffable (path) == false) return "";

  u8 check[8] = { 0 };

  const int fd = open (path, O_RDONLY | HC_O_NOINHERIT);

  if (fd == -1) return "";

  const ssize_t nread = read (fd, check, sizeof (check));

  close (fd);

  if (nread <= 0) return "";

  if ((check[0] == 0x1f) && (check[1] == 0x8b) && (check[2] == 0x08)) return "gzip";

  if (memcmp (check, XZ_SIG, sizeof (XZ_SIG)) == 0) return "xz";

  if (zstd_magic (check) == true) return "zstd";

  return "";
}

bool hc_path_has_bom (const char *path)
{
  u8 buf[8] = { 0 };

  HCFILE fp;

  if (hc_fopen_raw (&fp, path, "rb") == false) return false;

  const size_t nread = hc_fread (buf, 1, sizeof (buf), &fp);

  hc_fclose (&fp);

  if (nread < 1) return false;

  const int bom_size = hc_string_bom_size (buf);

  const bool has_bom = bom_size > 0;

  return has_bom;
}

bool hc_same_files (char *file1, char *file2)
{
  if ((file1 != NULL) && (file2 != NULL))
  {
    if (hc_path_is_fifo (file1) == true || hc_path_is_fifo (file2) == true)
    {
      return false;
    }

    struct stat tmpstat_file1;
    struct stat tmpstat_file2;

    memset (&tmpstat_file1, 0, sizeof (tmpstat_file1));
    memset (&tmpstat_file2, 0, sizeof (tmpstat_file2));

    int do_check = 0;

    HCFILE fp;

    if (hc_fopen (&fp, file1, "r") == true)
    {
      if (hc_fstat (&fp, &tmpstat_file1))
      {
        hc_fclose (&fp);

        return false;
      }

      hc_fclose (&fp);

      do_check++;
    }

    if (hc_fopen (&fp, file2, "r") == true)
    {
      if (hc_fstat (&fp, &tmpstat_file2))
      {
        hc_fclose (&fp);

        return false;
      }

      hc_fclose (&fp);

      do_check++;
    }

    if (do_check == 2)
    {
      tmpstat_file1.st_mode     = 0;
      tmpstat_file1.st_nlink    = 0;
      tmpstat_file1.st_uid      = 0;
      tmpstat_file1.st_gid      = 0;
      tmpstat_file1.st_rdev     = 0;
      tmpstat_file1.st_atime    = 0;

      #if defined (STAT_NANOSECONDS_ACCESS_TIME)
      tmpstat_file1.STAT_NANOSECONDS_ACCESS_TIME = 0;
      #endif

      #if defined (_POSIX)
      tmpstat_file1.st_blksize  = 0;
      tmpstat_file1.st_blocks   = 0;
      #endif

      tmpstat_file2.st_mode     = 0;
      tmpstat_file2.st_nlink    = 0;
      tmpstat_file2.st_uid      = 0;
      tmpstat_file2.st_gid      = 0;
      tmpstat_file2.st_rdev     = 0;
      tmpstat_file2.st_atime    = 0;

      #if defined (STAT_NANOSECONDS_ACCESS_TIME)
      tmpstat_file2.STAT_NANOSECONDS_ACCESS_TIME = 0;
      #endif

      #if defined (_POSIX)
      tmpstat_file2.st_blksize  = 0;
      tmpstat_file2.st_blocks   = 0;
      #endif

      if (memcmp (&tmpstat_file1, &tmpstat_file2, sizeof (struct stat)) == 0)
      {
        return true;
      }
    }
  }

  return false;
}

char *file_to_buffer (const char *filename)
{
  HCFILE fp;

  if (hc_fopen (&fp, filename, "r") == true)
  {
    struct stat st;

    memset (&st, 0, sizeof (st));

    if (hc_fstat (&fp, &st))
    {
      hc_fclose (&fp);

      return NULL;
    }

    char *buffer = malloc (st.st_size + 1);

    if (buffer == NULL)
    {
      hc_fclose (&fp);

      return NULL;
    }

    const size_t nread = hc_fread (buffer, 1, st.st_size, &fp);

    hc_fclose (&fp);

    // (size_t) -1 is a decode error rather than a length, and using it as one writes the terminator
    // at the end of the address space

    if (nread == (size_t) -1)
    {
      free (buffer);

      return NULL;
    }

    buffer[nread] = 0;

    return buffer;
  }

  return NULL;
}
