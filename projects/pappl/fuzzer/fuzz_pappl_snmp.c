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

// Fuzzes the SNMPv1 response decoder in pappl/snmp.c.
//
// PAPPL sends SNMP queries during network printer discovery and supply
// polling, and _papplSNMPRead() passes every UDP datagram it receives to
// asn1_decode_snmp().  Anyone on the LAN can answer those queries, so the
// input here is one datagram, capped at the size _papplSNMPRead() reads.
//
// The decoder is static, so this file includes snmp.c directly.

#include "pappl/snmp.c"
#include <stdint.h>


int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  unsigned char	buffer[_PAPPL_SNMP_MAX_PACKET];
					// Datagram, as _papplSNMPRead() sees it
  unsigned char	encoded[_PAPPL_SNMP_MAX_PACKET];
					// Re-encoded request
  _pappl_snmp_t	packet;			// Decoded packet
  char		oidstr[2048];		// OID as a string
  int		oid[_PAPPL_SNMP_MAX_OID];
					// Copy of the name OID


  if (size > sizeof(buffer))
    return (0);

  memcpy(buffer, data, size);

  if (asn1_decode_snmp(buffer, size, &packet))
    return (0);

  // Things device-network.c does with a decoded response...
  _papplSNMPOIDToString(packet.object_name, oidstr, sizeof(oidstr));
  _papplSNMPCopyOID(oid, packet.object_name, _PAPPL_SNMP_MAX_OID);
  (void)_papplSNMPIsOID(&packet, oid);
  (void)_papplSNMPIsOIDPrefixed(&packet, oid);

  if (packet.object_type == _PAPPL_ASN1_OID)
    _papplSNMPOIDToString(packet.object_value.oid, oidstr, sizeof(oidstr));

  // _papplSNMPWalk() sends the name of each response back as the next
  // Get-Next-Request once it has matched the walk prefix, so it has at least
  // two numbers.  Encode it the way _papplSNMPWrite() does.
  if (packet.object_name[0] >= 0 && packet.object_name[1] >= 0)
  {
    _pappl_snmp_t	request;	// Get-Next-Request
    int			i;		// Looping var

    memset(&request, 0, sizeof(request));
    request.version      = _PAPPL_SNMP_VERSION_1;
    request.request_type = _PAPPL_ASN1_GET_NEXT_REQUEST;
    request.request_id   = packet.request_id + 1;
    request.object_type  = _PAPPL_ASN1_NULL_VALUE;
    cupsCopyString(request.community, packet.community, sizeof(request.community));

    for (i = 0; i < (_PAPPL_SNMP_MAX_OID - 1) && packet.object_name[i] >= 0; i ++)
      request.object_name[i] = packet.object_name[i];
    request.object_name[i] = -1;

    (void)asn1_encode_snmp(encoded, sizeof(encoded), &request);
  }

  return (0);
}
