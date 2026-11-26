//
// libFuzzer harness for cups-browsed: IPP printer attributes -> local queue PPD
//
// cups-browsed creates local print queues for printers it discovers on the
// network. For every discovered printer it fetches the IPP printer
// attributes (Get-Printer-Attributes response), which are fully controlled
// by whatever device announced itself via DNS-SD. If several printers
// form a cluster, cups-browsed merges their attributes with its own code
// (get_cluster_attributes() and friends), and then generates a PPD with
// libppd's ppdCreatePPDFromIPP2().
//
// This harness feeds 1-3 fuzzed IPP messages, as they would come from
// remote printers, through exactly that code path, in-process, without
// network, cupsd or Avahi.
//
// Input format:
//   byte 0      number of printers in the cluster (1 + byte % 3)
//   byte 1      flags: bit 0 = color, bit 1 = duplex (applied to printer 0)
//   bytes 2...  concatenated IPP messages, one per printer
//
// cups-browsed is a single C file with static functions and its own
// main(), so it is included directly and main() is renamed.
//

#define main cups_browsed_main
#include "cups-browsed.c"
#undef main

#include <stdint.h>

#define FUZZ_QUEUE_NAME	"fuzz_cluster"
#define FUZZ_MAX_PRINTERS	3

// Memory reader for ippReadIO()
typedef struct
{
  const uint8_t	*data;
  size_t	size;
  size_t	pos;
} fuzz_reader_t;

static ssize_t
fuzz_read_cb(void *ctx, ipp_uchar_t *buffer, size_t bytes)
{
  fuzz_reader_t	*r = (fuzz_reader_t *)ctx;
  size_t	avail = r->size - r->pos;

  if (bytes > avail)
    bytes = avail;

  memcpy(buffer, r->data + r->pos, bytes);
  r->pos += bytes;

  return ((ssize_t)bytes);
}

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
  (void)argc;
  (void)argv;

  // Keep cups-browsed quiet: debug_printf() writes nothing unless
  // debug logging is enabled.
  debug_stderr = 0;
  debug_logfile = 0;

  return (0);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  fuzz_reader_t		reader;
  remote_printer_t	printers[FUZZ_MAX_PRINTERS];
  int			num_printers, i, n = 0;
  ipp_t			*merged = NULL;
  cups_array_t		*conflicts = NULL, *sizes = NULL;
  char			*default_pagesize = NULL;
  const char		*default_color = NULL;
  ipp_t			*response;
  ipp_attribute_t	*attr;
  char			make_model[256] = "";
  char			ppdname[1024];
  char			msg[1024];

  if (size < 3)
    return (0);

  num_printers = 1 + data[0] % FUZZ_MAX_PRINTERS;
  reader.data  = data + 2;
  reader.size  = size - 2;
  reader.pos   = 0;

  memset(printers, 0, sizeof(printers));
  remote_printers = cupsArrayNew(NULL, NULL);

  // Decode one IPP message per printer, like cfGetPrinterAttributes()
  // would return them from the network
  for (i = 0; i < num_printers && reader.pos < reader.size; i ++)
  {
    ipp_t *attrs = ippNew();

    if (ippReadIO(&reader, (ipp_iocb_t)fuzz_read_cb, 1, NULL, attrs) !=
	IPP_STATE_DATA)
    {
      ippDelete(attrs);
      break;
    }

    // cfGetPrinterAttributes() drops responses which do not pass
    // ippValidateAttributes(), so do the same here
    if (!ippValidateAttributes(attrs))
    {
      ippDelete(attrs);
      break;
    }

    printers[n].queue_name = (char *)FUZZ_QUEUE_NAME;
    printers[n].status     = STATUS_CONFIRMED;
    printers[n].prattrs    = attrs;
    printers[n].color      = (n == 0) ? (data[1] & 1) : 0;
    printers[n].duplex     = (n == 0) ? ((data[1] >> 1) & 1) : 0;
    cupsArrayAdd(remote_printers, &printers[n]);
    n ++;
  }

  if (n == 0)
    goto done;

  // Same sequence as create_queue() for a cluster
  if (n == 1)
  {
    response = printers[0].prattrs;
    if ((attr = ippFindAttribute(response, "printer-make-and-model",
				 IPP_TAG_TEXT)) != NULL &&
	ippGetString(attr, 0, NULL))
      strlcpy(make_model, ippGetString(attr, 0, NULL), sizeof(make_model));
  }
  else
  {
    merged = get_cluster_attributes((char *)FUZZ_QUEUE_NAME);
    if ((attr = ippFindAttribute(merged, "printer-make-and-model",
				 IPP_TAG_TEXT)) != NULL &&
	ippGetString(attr, 0, NULL))
      strlcpy(make_model, ippGetString(attr, 0, NULL), sizeof(make_model));

    default_pagesize = (char *)calloc(32, 1);
    conflicts = generate_cluster_conflicts((char *)FUZZ_QUEUE_NAME, merged);
    sizes = get_cluster_sizes((char *)FUZZ_QUEUE_NAME);
    get_cluster_default_attributes(&merged, (char *)FUZZ_QUEUE_NAME,
				   default_pagesize, &default_color);
    response = merged;
  }

  ppdname[0] = '\0';
  if (ppdCreatePPDFromIPP2(ppdname, sizeof(ppdname), response, make_model,
			   NULL, printers[0].color, printers[0].duplex,
			   conflicts, sizes, default_pagesize, default_color,
			   msg, sizeof(msg)) && ppdname[0])
    unlink(ppdname);

done:
  free(default_pagesize);
  cupsArrayDelete(conflicts);
  cupsArrayDelete(sizes);
  ippDelete(merged);
  for (i = 0; i < n; i ++)
    ippDelete(printers[i].prattrs);
  cupsArrayDelete(remote_printers);
  remote_printers = NULL;

  return (0);
}
