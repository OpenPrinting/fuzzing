/*
   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at
       http://www.apache.org/licenses/LICENSE-2.0
   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/

// Fuzzes papplClientGetForm(), the web interface form parser.
//
// The form body is sent as a real HTTP POST over a local socket, so the
// parser reads it through httpRead() exactly as it does for a browser.
//
// Input layout:
//   byte 0:          bit 0 clear = application/x-www-form-urlencoded
//                    bit 0 set   = multipart/form-data
//   multipart only:  byte 1 = boundary length N (1-70), then N boundary bytes
//   rest:            the request body

#include "pappl/client-private.h"
#include "pappl/system-private.h"
#include <stdint.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define MAX_BODY	(96 * 1024)	// Must fit in the socket send buffer

static pappl_system_t	*fuzz_system = NULL;
static int		listen_fd = -1;
static char		sock_path[sizeof(((struct sockaddr_un *)0)->sun_path)];


static void
remove_socket(void)
{
  if (sock_path[0])
    unlink(sock_path);
}


static bool
fuzz_init(void)
{
  struct sockaddr_un	addr;		// Listen address
  const char		*tmpdir;	// Temporary directory


  if (listen_fd >= 0)
    return (true);

  if ((tmpdir = getenv("TMPDIR")) == NULL)
    tmpdir = "/tmp";

  // Log at DEBUG level so the "Line '%s'" messages format every header line.
  if ((fuzz_system = papplSystemCreate(PAPPL_SOPTIONS_NONE, "fuzz", 0, NULL, tmpdir, "/dev/null", PAPPL_LOGLEVEL_DEBUG, NULL, false)) == NULL)
    return (false);

  snprintf(sock_path, sizeof(sock_path), "%s/pappl-form-%d.sock", tmpdir, (int)getpid());
  unlink(sock_path);
  atexit(remove_socket);

  memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_LOCAL;
  cupsCopyString(addr.sun_path, sock_path, sizeof(addr.sun_path));

  if ((listen_fd = socket(AF_LOCAL, SOCK_STREAM, 0)) < 0)
    return (false);

  if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) || listen(listen_fd, 4))
  {
    close(listen_fd);
    listen_fd = -1;
    return (false);
  }

  return (true);
}


static bool
write_all(int fd, const void *data, size_t size)
{
  const char	*ptr = (const char *)data;
  ssize_t	bytes;


  while (size > 0)
  {
    if ((bytes = write(fd, ptr, size)) <= 0)
      return (false);

    ptr  += bytes;
    size -= (size_t)bytes;
  }

  return (true);
}


int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  bool			multipart;	// Multipart form?
  char			boundary[71],	// Multipart boundary
			header[512];	// Request header
  size_t		blen = 0;	// Boundary length
  int			peer_fd = -1;	// Client end of the connection
  int			sndbuf = 2 * MAX_BODY;
					// Send buffer size
  struct sockaddr_un	addr;		// Socket address
  http_t		*http = NULL;	// Server end of the connection
  char			uri[1024];	// Request URI
  http_state_t		state;		// Request state
  http_status_t		status;		// Header status
  pappl_client_t	client;		// Client
  cups_option_t		*form = NULL;	// Form variables
  size_t		num_form;	// Number of form variables


  if (size < 1 || !fuzz_init())
    return (0);

  multipart = data[0] & 1;
  data ++;
  size --;

  if (multipart)
  {
    if (size < 1 || (blen = data[0]) < 1 || blen > 70 || size < blen + 1)
      return (0);

    memcpy(boundary, data + 1, blen);
    boundary[blen] = '\0';

    // Header values can't contain these.
    if (strpbrk(boundary, "\r\n") || strlen(boundary) != blen)
      return (0);

    data += blen + 1;
    size -= blen + 1;
  }

  if (size > MAX_BODY)
    return (0);

  if (multipart)
    snprintf(header, sizeof(header), "POST /fuzz HTTP/1.1\r\nHost: localhost\r\nContent-Type: multipart/form-data; boundary=%s\r\nContent-Length: %u\r\n\r\n", boundary, (unsigned)size);
  else
    snprintf(header, sizeof(header), "POST /fuzz HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %u\r\n\r\n", (unsigned)size);

  // Connect, send the whole request, then accept the server end.
  memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_LOCAL;
  cupsCopyString(addr.sun_path, sock_path, sizeof(addr.sun_path));

  if ((peer_fd = socket(AF_LOCAL, SOCK_STREAM, 0)) < 0)
    return (0);

  setsockopt(peer_fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));

  if (connect(peer_fd, (struct sockaddr *)&addr, sizeof(addr)))
    goto done;

  if (!write_all(peer_fd, header, strlen(header)) || !write_all(peer_fd, data, size))
    goto done;

  shutdown(peer_fd, SHUT_WR);

  if ((http = httpAcceptConnection(listen_fd, true)) == NULL)
    goto done;

  // Read the request line and header fields the way client.c does.
  while ((state = httpReadRequest(http, uri, sizeof(uri))) == HTTP_STATE_WAITING)
    ;

  if (state != HTTP_STATE_POST)
    goto done;

  while ((status = httpUpdate(http)) == HTTP_STATUS_CONTINUE)
    ;

  if (status != HTTP_STATUS_OK)
    goto done;

  memset(&client, 0, sizeof(client));
  client.system    = fuzz_system;
  client.number    = 1;
  client.http      = http;
  client.operation = state;
  cupsCopyString(client.uri, uri, sizeof(client.uri));

  num_form = papplClientGetForm(&client, &form);

  cupsFreeOptions(num_form, form);
  _papplClientCleanTempFiles(&client);

  done:

  httpClose(http);
  close(peer_fd);

  return (0);
}
