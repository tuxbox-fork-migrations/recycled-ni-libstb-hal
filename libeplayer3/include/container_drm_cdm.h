#ifndef CONTAINER_DRM_CDM_H_
#define CONTAINER_DRM_CDM_H_

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct AVFormatContext;
struct AVPacket;

/*
 * CENC through Google's Widevine CDM (libwidevinecdm.so), the way Kodi's
 * inputstream.adaptive takes it: the CDM asks for the license and decrypts
 * the samples, the content keys never leave it. The player gets clear, still
 * compressed packets for the hardware decoders.
 *
 * Used for all drmhandler parameters once a CDM is on the box (Google does not
 * allow it in an image), before a device file they may name:
 *
 *   /var/tuxbox/config/widevine/libwidevinecdm.so
 *
 * or the directory LIBEPLAYER3_WIDEVINE_DIR names. The buildsystem's package
 * widevine-cdm fetches it at boot. glibc 2.36 and later refuse the 32-bit ARM
 * CDM as it comes, it lacks a version note; that package adds it.
 */

typedef struct ContainerDrmCdm_s ContainerDrmCdm_t;

/* whether a CDM is there to be loaded */
int32_t container_drm_cdm_present(void);

/*
 * Asks for the licenses of an opened input. The pssh boxes come from its
 * streams, else from the manifest at uri; each gets a session of its own, so
 * video and audio may have separate keys, and a license that is refused
 * costs only the tracks it is for.
 *
 *   @params     drmhandler parameters (container_drmhandler.h): license_url,
 *               license_headers
 *   @cancelled  polled with opaque during network requests, non-zero ends them
 *
 * Returns 1 with *out set once a key is usable, 0 without a Widevine pssh box
 * (a clear stream, as some channels of a protected service are), < 0 when no
 * license was to be had (the reason is in the log).
 */
int32_t container_drm_cdm_open(ContainerDrmCdm_t **out, struct AVFormatContext *ctx, const char *uri,
                               const char *params, int32_t (*cancelled)(void *), void *opaque);

/* Decrypts a packet that carries AV_PKT_DATA_ENCRYPTION_INFO in place, any
 * other stays as it is. < 0: it cannot be decrypted and is of no use. */
int32_t container_drm_cdm_decrypt(ContainerDrmCdm_t *cdm, struct AVPacket *pkt);

void container_drm_cdm_close(ContainerDrmCdm_t *cdm);

#ifdef __cplusplus
}
#endif

#endif
