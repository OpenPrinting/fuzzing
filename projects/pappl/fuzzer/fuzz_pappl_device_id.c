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

// Fuzzes papplDeviceParseID(), the IEEE-1284 device ID parser.
//
// Device IDs come from the printer: from the USB descriptor and from SNMP
// replies during network discovery (device-network.c).

#include <pappl/device.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>


int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  char		*device_id;		// Device ID string
  cups_option_t	*pairs;			// Key/value pairs
  size_t	num_pairs;		// Number of pairs


  // 1284 device IDs have a 16-bit length prefix.
  if (size > 65535)
    return (0);

  if ((device_id = malloc(size + 1)) == NULL)
    return (0);

  memcpy(device_id, data, size);
  device_id[size] = '\0';

  num_pairs = papplDeviceParseID(device_id, &pairs);

  // Same lookups device-network.c and printer-usb.c make on the result.
  (void)cupsGetOption("MANUFACTURER", num_pairs, pairs);
  (void)cupsGetOption("MFG", num_pairs, pairs);
  (void)cupsGetOption("MODEL", num_pairs, pairs);
  (void)cupsGetOption("MDL", num_pairs, pairs);
  (void)cupsGetOption("CMD", num_pairs, pairs);

  cupsFreeOptions(num_pairs, pairs);
  free(device_id);

  return (0);
}
