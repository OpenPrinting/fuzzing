/*
 * Round-trip fuzztest for `cupsRasterWritePixels` and `cupsRasterReadPixels`.
 *
 * Copyright © 2026 by OpenPrinting.
 *
 * Licensed under Apache License v2.0.  See the file "LICENSE" for more
 * information.
 *
 * The input picks the stream mode, the page headers, the pixel data and the
 * sizes of the write and read calls.  The pages are written with one chunking
 * and read back with another, and the fuzzer aborts when:
 *
 * - a call does not return what the API documents: a call with at least one
 *   line writes or reads as many whole lines as fit, but no more than are
 *   left on the page, and returns that many bytes; a partial line returns 0,
 * - the pixels read back differ from the pixels written, or
 * - the page header read back does not match the one written.
 *
 * Bugs of this kind (OpenPrinting/cups#1857, #1838) do not crash, so the
 * header-only fuzz_raster can't find them.
 */

#include <cups/raster.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define kMaxInputLength 65536
#define kMaxWidth       256
#define kMaxHeight      32
#define kMaxPages       3


/*
 * Input reader...
 */

typedef struct
{
  const uint8_t *data;
  size_t        size,
                pos;
} input_t;

static unsigned
next_byte(input_t *in)
{
  return (in->pos < in->size ? in->data[in->pos ++] : 0);
}


/*
 * Memory stream for the raster callbacks...
 */

typedef struct
{
  unsigned char *buf;
  size_t        len,
                alloc,
                pos;
} stream_t;

static ssize_t
stream_write(void *ctx, unsigned char *buffer, size_t length)
{
  stream_t *s = (stream_t *)ctx;

  if (s->len + length > s->alloc)
  {
    size_t        alloc = 2 * (s->len + length) + 1024;
    unsigned char *buf  = realloc(s->buf, alloc);

    if (!buf)
      return (-1);

    s->buf   = buf;
    s->alloc = alloc;
  }

  memcpy(s->buf + s->len, buffer, length);
  s->len += length;

  return ((ssize_t)length);
}

static ssize_t
stream_read(void *ctx, unsigned char *buffer, size_t length)
{
  stream_t *s = (stream_t *)ctx;

  if (length > s->len - s->pos)
    length = s->len - s->pos;

  memcpy(buffer, s->buf + s->pos, length);
  s->pos += length;

  return ((ssize_t)length);
}


/*
 * Page setup...
 */

typedef struct
{
  cups_cspace_t cspace;
  unsigned      numcolors;
} cspace_t;

static const cspace_t cspaces[] =
{
  { CUPS_CSPACE_W,        1 },
  { CUPS_CSPACE_K,        1 },
  { CUPS_CSPACE_SW,       1 },
  { CUPS_CSPACE_RGB,      3 },
  { CUPS_CSPACE_SRGB,     3 },
  { CUPS_CSPACE_ADOBERGB, 3 },
  { CUPS_CSPACE_CIELab,   3 },
  { CUPS_CSPACE_CMYK,     4 },
  { CUPS_CSPACE_KCMY,     4 },
  { CUPS_CSPACE_DEVICE2,  2 },
  { CUPS_CSPACE_DEVICE6,  6 }
};

static const unsigned bits[] = { 1, 2, 4, 8, 16 };

typedef struct
{
  cups_page_header2_t header;
  unsigned            rows;		/* Lines written = height, times colors if planar */
  unsigned char       *pixels;		/* rows * cupsBytesPerLine bytes */
} page_t;

static int
setup_page(input_t *in, cups_mode_t mode, page_t *page)
{
  cups_page_header2_t *h = &page->header;
  const cspace_t      *cs = cspaces + next_byte(in) % (sizeof(cspaces) / sizeof(cspaces[0]));
  unsigned            bpc = bits[next_byte(in) % (sizeof(bits) / sizeof(bits[0]))];
  unsigned            order = next_byte(in) % 3;
  unsigned            bpl, row, i;

  memset(h, 0, sizeof(*h));

  if (mode == CUPS_RASTER_WRITE_PWG || mode == CUPS_RASTER_WRITE_APPLE)
  {
   /*
    * PWG and Apple raster are chunked, and Apple raster is 8 or 16 bits
    * per color in a few color spaces only...
    */

    order = CUPS_ORDER_CHUNKED;

    if (mode == CUPS_RASTER_WRITE_APPLE)
    {
      static const cspace_t apple[] =
      {
        { CUPS_CSPACE_SW,       1 },
        { CUPS_CSPACE_SRGB,     3 },
        { CUPS_CSPACE_ADOBERGB, 3 },
        { CUPS_CSPACE_W,        1 },
        { CUPS_CSPACE_RGB,      3 },
        { CUPS_CSPACE_CMYK,     4 }
      };

      cs  = apple + (unsigned)cs->cspace % (sizeof(apple) / sizeof(apple[0]));
      bpc = bpc < 16 ? 8 : 16;
    }
  }

  h->cupsWidth        = 1 + next_byte(in) % kMaxWidth;
  h->cupsHeight       = 1 + next_byte(in) % kMaxHeight;
  h->cupsColorSpace   = cs->cspace;
  h->cupsNumColors    = cs->numcolors;
  h->cupsColorOrder   = (cups_order_t)order;
  h->cupsBitsPerColor = bpc;
  h->cupsBitsPerPixel = order == CUPS_ORDER_CHUNKED ? bpc * cs->numcolors : bpc;
  h->HWResolution[0]  = 300;
  h->HWResolution[1]  = 300;

  bpl = (h->cupsWidth * h->cupsBitsPerPixel + 7) / 8;
  if (order == CUPS_ORDER_BANDED)
    bpl *= cs->numcolors;

  h->cupsBytesPerLine = bpl;
  page->rows          = order == CUPS_ORDER_PLANAR ? h->cupsHeight * cs->numcolors : h->cupsHeight;

  if ((page->pixels = malloc((size_t)page->rows * bpl)) == NULL)
    return (0);

 /*
  * Fill the lines: repeat the previous line (the compressor's repeat
  * count), a constant byte, input bytes, or a repeated pixel...
  */

  for (row = 0; row < page->rows; row ++)
  {
    unsigned char *line = page->pixels + (size_t)row * bpl;
    unsigned      kind = next_byte(in) % 4;

    if (kind == 0 && row > 0)
    {
      memcpy(line, line - bpl, bpl);
    }
    else if (kind == 1)
    {
      memset(line, (int)next_byte(in), bpl);
    }
    else if (kind == 2)
    {
      for (i = 0; i < bpl; i ++)
        line[i] = (unsigned char)next_byte(in);
    }
    else
    {
      unsigned char pixel[8];
      unsigned      plen = 1 + next_byte(in) % 8;

      for (i = 0; i < plen; i ++)
        pixel[i] = (unsigned char)next_byte(in);
      for (i = 0; i < bpl; i ++)
        line[i] = pixel[i % plen];
    }
  }

  return (1);
}


/*
 * Pick the length of the next call and the bytes the API must return for it.
 */

static unsigned
chunk_length(input_t   *in,
             unsigned  bpl,
             unsigned  left,		/* Lines left on the page */
             unsigned  *expected)
{
  unsigned c = in->pos < in->size ? next_byte(in) : 2;
					/* Out of input: one whole line, so the
					   page always ends */

  if (c % 8 == 0 && bpl > 1)
  {
    /* Partial line */
    *expected = 0;
    return (1 + (c / 8) % (bpl - 1));
  }
  else if (c % 8 == 1)
  {
    /* More lines than are left on the page, maybe plus a partial line */
    *expected = left * bpl;
    return ((left + 1 + (c / 8) % 3) * bpl + (c / 32) % bpl);
  }
  else
  {
    /* One to four whole lines, maybe plus a partial line */
    unsigned lines = 1 + (c / 8) % 4;

    if (lines > left)
      lines = left;

    *expected = lines * bpl;
    return (lines * bpl + ((c & 0x80) ? (c / 8) % bpl : 0));
  }
}


/*
 * Make the call buffer big enough for any length chunk_length() returns:
 * up to all the lines left plus four more.
 */

static int
grow_buffer(unsigned char **buf, size_t *bufsize, const page_t *page)
{
  size_t need = (size_t)(page->rows + 4) * page->header.cupsBytesPerLine;

  if (need > *bufsize)
  {
    unsigned char *temp = realloc(*buf, need);

    if (!temp)
      return (0);

    *buf     = temp;
    *bufsize = need;
  }

  return (1);
}


static void
fail(const char *what, unsigned page, unsigned row, unsigned len, unsigned got, unsigned expected)
{
  fprintf(stderr, "fuzz_raster_pixels: %s: page %u, line %u, len=%u: got %u, expected %u\n", what, page, row, len, got, expected);
  abort();
}


extern int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  input_t             in = { data, size, 0 };
  stream_t            stream = { NULL, 0, 0, 0 };
  static const cups_mode_t modes[] =
  {
    CUPS_RASTER_WRITE,
    CUPS_RASTER_WRITE_COMPRESSED,
    CUPS_RASTER_WRITE_PWG,
    CUPS_RASTER_WRITE_APPLE
  };
  cups_mode_t         mode;
  page_t              pages[kMaxPages];
  unsigned            npages, written = 0, p, row, len, got, expected;
  unsigned char       *buf = NULL;
  size_t              bufsize = 0;
  cups_raster_t       *ras;
  cups_page_header2_t header;

  if (size < 8 || size > kMaxInputLength)
    return (0);

  memset(pages, 0, sizeof(pages));

  mode   = modes[next_byte(&in) % 4];
  npages = 1 + next_byte(&in) % kMaxPages;

 /*
  * Write the pages...
  */

  if ((ras = cupsRasterOpenIO(stream_write, &stream, mode)) == NULL)
    goto done;

  for (p = 0; p < npages; p ++)
  {
    page_t   *page = pages + p;
    unsigned bpl;

    if (!setup_page(&in, mode, page))
      break;

    if (!cupsRasterWriteHeader2(ras, &page->header))
    {
      /* Header rejected - only a problem if the header is valid, which
         the reader side would show; stop here */
      free(page->pixels);
      page->pixels = NULL;
      break;
    }

    bpl = page->header.cupsBytesPerLine;

    if (!grow_buffer(&buf, &bufsize, page))
      break;

    for (row = 0; row < page->rows;)
    {
      len = chunk_length(&in, bpl, page->rows - row, &expected);

      memset(buf, 0, len);
      if (expected)
        memcpy(buf, page->pixels + (size_t)row * bpl, expected);
      if (len > expected)
      {
        /* Bytes past the whole lines that fit: the next lines, if any */
        size_t extra = len - expected,
               avail = (size_t)(page->rows - row) * bpl - expected;

        memcpy(buf + expected, page->pixels + (size_t)row * bpl + expected, extra < avail ? extra : avail);
      }

      if ((got = cupsRasterWritePixels(ras, buf, len)) != expected)
        fail("cupsRasterWritePixels", p, row, len, got, expected);

      row += expected / bpl;
    }

    /* The page is complete, so even a whole line must be refused now */
    if ((got = cupsRasterWritePixels(ras, buf, bpl)) != 0)
      fail("cupsRasterWritePixels after end of page", p, row, bpl, got, 0);

    written ++;
  }

  cupsRasterClose(ras);

 /*
  * Read them back with a different chunking...
  */

  if ((ras = cupsRasterOpenIO(stream_read, &stream, CUPS_RASTER_READ)) == NULL)
  {
    if (written > 0)
      fail("cupsRasterOpenIO(READ)", 0, 0, 0, 0, 1);
    goto done;
  }

  for (p = 0; p < written; p ++)
  {
    page_t   *page = pages + p;
    unsigned bpl = page->header.cupsBytesPerLine;

    if (!grow_buffer(&buf, &bufsize, page))
      break;

    if (!cupsRasterReadHeader2(ras, &header))
      fail("cupsRasterReadHeader2", p, 0, 0, 0, 1);

    if (header.cupsWidth != page->header.cupsWidth || header.cupsHeight != page->header.cupsHeight || header.cupsBytesPerLine != bpl || header.cupsBitsPerPixel != page->header.cupsBitsPerPixel || header.cupsColorOrder != page->header.cupsColorOrder)
      fail("cupsRasterReadHeader2 header mismatch", p, 0, header.cupsBytesPerLine, header.cupsWidth, page->header.cupsWidth);

    for (row = 0; row < page->rows;)
    {
      len = chunk_length(&in, bpl, page->rows - row, &expected);

      if ((got = cupsRasterReadPixels(ras, buf, len)) != expected)
        fail("cupsRasterReadPixels", p, row, len, got, expected);

      if (memcmp(buf, page->pixels + (size_t)row * bpl, expected))
        fail("cupsRasterReadPixels data mismatch", p, row, len, got, expected);

      row += expected / bpl;
    }

    if ((got = cupsRasterReadPixels(ras, buf, bpl)) != 0)
      fail("cupsRasterReadPixels after end of page", p, row, bpl, got, 0);
  }

  cupsRasterClose(ras);

  done:

  for (p = 0; p < kMaxPages; p ++)
    free(pages[p].pixels);
  free(stream.buf);
  free(buf);

  return (0);
}
