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

// Fuzzes the supply level code for network printers in device-network.c.
//
// pappl_socket_supplies() walks the Printer MIB supply and colorant tables
// over SNMP and turns the replies into pappl_supply_t levels, descriptions
// and colors.  _papplSNMPRead() accepts any datagram on the socket, so any
// host on the LAN can answer.  This harness queues the fuzzed datagrams on
// the device's SNMP socket and then calls the real pappl_socket_supplies().
//
// Input layout:
//   byte 0:  character set of the supply descriptions (index into charsets[])
//   rest:    datagrams, each as a 2-byte big-endian length and the data
//
// The functions are static, so this file includes device-network.c directly.

#include "pappl/device-network.c"
#include <stdint.h>

#define MAX_DATAGRAMS	64		// Fits in the socket receive buffer

static const int charsets[] =		// prtLocalizationCharacterSet values
{
  _PAPPL_TC_csASCII,
  _PAPPL_TC_csUTF8,
  _PAPPL_TC_csISOLatin1,
  _PAPPL_TC_csShiftJIS,
  _PAPPL_TC_csUnicode,
  _PAPPL_TC_csUTF16BE,
  _PAPPL_TC_csUTF16LE,
  _PAPPL_TC_csUCS4,
  _PAPPL_TC_csUTF32,
  _PAPPL_TC_csUTF32LE,
  _PAPPL_TC_csWindows31J,
  _PAPPL_TC_csUnicodeLatin1,
  12345					// Unknown
};


// A reply outside every walk prefix (sysName.0 = "end"), which ends a walk.
// The OID differs from the Printer MIB prefixes in the 7th number, so it is
// never mistaken for one of them, even by an OID comparison that stops at
// the shorter OID.
static const unsigned char end_walk[] =
{
  0x30, 0x29, 0x02, 0x01, 0x00, 0x04, 0x06, 'p', 'u', 'b', 'l', 'i', 'c',
  0xa2, 0x1c, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00,
  0x30, 0x11, 0x30, 0x0f, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x05, 0x00,
  0x04, 0x03, 'e', 'n', 'd'
};


int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  _pappl_socket_t	*sock = NULL;	// Socket device data
  struct _pappl_device_s device;	// Device
  pappl_supply_t	supplies[_PAPPL_MAX_SNMP_SUPPLY];
					// Supplies returned
  int			sender = -1;	// Socket the replies come from
  struct sockaddr_in	addr;		// SNMP socket address
  socklen_t		addrlen = sizeof(addr);
  int			count = 0,	// Number of datagrams
			i;		// Looping var


  if (size < 1)
    return (0);

  if ((sock = calloc(1, sizeof(_pappl_socket_t))) == NULL)
    return (0);

  sock->fd      = -1;
  sock->charset = charsets[data[0] % (sizeof(charsets) / sizeof(charsets[0]))];
  data ++;
  size --;

  // The SNMP socket on 127.0.0.1; queries go to 127.0.0.1:161, where nothing
  // listens, which is fine since unconnected UDP sockets don't see errors.
  if ((sock->list = httpAddrGetList("127.0.0.1", AF_INET, "161")) == NULL)
    goto done;
  sock->addr = sock->list;

  if ((sock->snmp_fd = _papplSNMPOpen(AF_INET)) < 0)
    goto done;

  // A dropped datagram could be one of the replies that end a walk, so make
  // room for all of them.
  int rcvbuf = 1024 * 1024;
  setsockopt(sock->snmp_fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

  memset(&addr, 0, sizeof(addr));
  addr.sin_family      = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

  if (bind(sock->snmp_fd, (struct sockaddr *)&addr, sizeof(addr)) || getsockname(sock->snmp_fd, (struct sockaddr *)&addr, &addrlen))
    goto done;

  if ((sender = socket(AF_INET, SOCK_DGRAM, 0)) < 0)
    goto done;

  // Queue the replies.  Loopback delivery is synchronous, so they are all
  // waiting by the time sendto() returns.
  while (size >= 2 && count < MAX_DATAGRAMS)
  {
    size_t len = ((size_t)data[0] << 8) | data[1];

    data += 2;
    size -= 2;

    if (len > size)
      len = size;
    if (len > _PAPPL_SNMP_MAX_PACKET)
      len = _PAPPL_SNMP_MAX_PACKET;

    sendto(sender, data, len, 0, (struct sockaddr *)&addr, sizeof(addr));
    data += len;
    size -= len;
    count ++;
  }

  // The two pappl_socket_supplies() calls below do up to four walks (two
  // each while no supplies are known).  Each walk stops at the first reply
  // outside its prefix, so four of these make sure no walk waits for the
  // 2 second timeout.
  for (i = 0; i < 4; i ++)
    sendto(sender, end_walk, sizeof(end_walk), 0, (struct sockaddr *)&addr, sizeof(addr));

  memset(&device, 0, sizeof(device));
  device.device_data = sock;

  // First call walks the supply and colorant tables, the second just the
  // levels (the path taken for every later status update).
  pappl_socket_supplies(&device, _PAPPL_MAX_SNMP_SUPPLY, supplies);
  pappl_socket_supplies(&device, _PAPPL_MAX_SNMP_SUPPLY, supplies);

  done:

  if (sender >= 0)
    close(sender);
  if (sock->snmp_fd > 0)
    close(sock->snmp_fd);
  httpAddrFreeList(sock->list);
  free(sock);

  return (0);
}
