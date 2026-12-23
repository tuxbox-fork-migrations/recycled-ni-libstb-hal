/*
 * CENC through Google's Widevine CDM, see container_drm_cdm.h.
 *
 * The CDM is loaded once per process, every input has an instance of its own
 * with one temporary session per pssh box. Only the decrypt path is used.
 *
 * After common/widevine/widevine.cpp and libgeneric-pc/cenc_stream.cpp of
 * https://github.com/MarkusVolk/libstb-hal (host, timers, how samples are
 * handed over), Copyright (C) 2026 Markus Volk, GPL-2.0-or-later.
 * cdm/ is Chromium's CDM interface, BSD-3-Clause.
 *
 * License: GPL-2.0-or-later
 */

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <curl/curl.h>

extern "C" {
#include <libavformat/avformat.h>
#include <libavutil/base64.h>
#include <libavutil/encryption_info.h>
#include <libavutil/macros.h>
#include "debug.h"
#include "container_drmhandler.h"
}

#include "cdm/content_decryption_module.h"
#include "container_drm_cdm.h"

#define CDM_DIR "/var/tuxbox/config/widevine"
#define CDM_LIBRARY "libwidevinecdm.so"
#define CDM_CA_BUNDLE "/etc/ssl/certs/ca-certificates.crt"
#define CDM_MAX_SESSIONS 8
/* a service certificate, then the license; one more for a server that asks */
#define CDM_MAX_ROUNDS 3
#define CDM_WAIT_MS 5000
#define CDM_HTTP_TIMEOUT_S 20L
#define CDM_LICENSE_MAX (1024 * 1024)

#define cdm_info(fmt, x...) hal_info("[cdm] " fmt, ##x)

typedef std::vector<uint8_t> Bytes;

static const char KEY_SYSTEM[] = "com.widevine.alpha";
static const uint8_t WIDEVINE_SYSTEM_ID[16] = {
	0xed, 0xef, 0x8b, 0xa9, 0x79, 0xd6, 0x4a, 0xce, 0xa3, 0xc8, 0x27, 0xdc, 0xd5, 0x1d, 0x21, 0xed
};

/* ***************************** */
/* The library                   */
/* ***************************** */
typedef void *(*CreateCdm_t)(int, const char *, uint32_t, GetCdmHostFunc, void *);

static std::string cdm_path(const char *file)
{
	const char *dir = getenv("LIBEPLAYER3_WIDEVINE_DIR");

	return std::string(dir && *dir ? dir : CDM_DIR) + "/" + file;
}

/* loaded on first use and never unloaded: the CDM keeps state of its own */
static CreateCdm_t cdm_module(void)
{
	static std::mutex lock;
	static CreateCdm_t create = NULL;
	std::lock_guard<std::mutex> guard(lock);

	if (create)
		return create;

	std::string path = cdm_path(CDM_LIBRARY);
	void *handle = dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
	if (!handle)
	{
		const char *e = dlerror();
		cdm_info("%s\n", e ? e : "the CDM cannot be loaded");
		return NULL;
	}
	void (*init)(void) = (void (*)(void))dlsym(handle, "InitializeCdmModule_4");
	const char *(*version)(void) = (const char *(*)(void))dlsym(handle, "GetCdmVersion");
	CreateCdm_t c = (CreateCdm_t)dlsym(handle, "CreateCdmInstance");
	if (!init || !version || !c)
	{
		cdm_info("%s is not a CDM of module version 4\n", path.c_str());
		dlclose(handle);
		return NULL;
	}
	init();
	create = c;
	cdm_info("CDM %s from %s\n", version(), path.c_str());
	return create;
}

/* ***************************** */
/* License transport             */
/* ***************************** */
static size_t http_append(char *p, size_t size, size_t n, void *out)
{
	std::string *s = (std::string *)out;

	if (s->size() + size * n > CDM_LICENSE_MAX)
		return 0;
	s->append(p, size * n);
	return size * n;
}

struct Cancel
{
	int32_t (*cb)(void *);
	void *opaque;
	bool operator()() const { return cb && cb(opaque); }
};

static int http_progress(void *cancel, curl_off_t, curl_off_t, curl_off_t, curl_off_t)
{
	return (*(const Cancel *)cancel)();
}

static bool http_post(const std::string &url, const std::vector<std::string> &headers,
                      const std::string &body, const Cancel &cancelled, std::string &answer)
{
	static std::once_flag once;
	std::call_once(once, [] { curl_global_init(CURL_GLOBAL_DEFAULT); });

	CURL *e = curl_easy_init();
	if (!e)
		return false;

	struct curl_slist *list = NULL;
	bool content_type = false;
	for (size_t i = 0; i < headers.size(); i++)
	{
		if (!strncasecmp(headers[i].c_str(), "content-type:", 13))
			content_type = true;
		list = curl_slist_append(list, headers[i].c_str());
	}
	/* as container_drm.c: some servers refuse a Content-Type nobody asked for */
	if (!content_type)
		list = curl_slist_append(list, "Content-Type:");

	answer.clear();
	curl_easy_setopt(e, CURLOPT_URL, url.c_str());
	curl_easy_setopt(e, CURLOPT_NOSIGNAL, 1L);
	/* the address comes from a script or a list: no file:// and the like */
	curl_easy_setopt(e, CURLOPT_PROTOCOLS_STR, "http,https");
	curl_easy_setopt(e, CURLOPT_REDIR_PROTOCOLS_STR, "http,https");
	/* the images have no hashed certificate directory, name the bundle */
	if (access(CDM_CA_BUNDLE, R_OK) == 0)
		curl_easy_setopt(e, CURLOPT_CAINFO, CDM_CA_BUNDLE);
	curl_easy_setopt(e, CURLOPT_TIMEOUT, CDM_HTTP_TIMEOUT_S);
	curl_easy_setopt(e, CURLOPT_HTTPHEADER, list);
	curl_easy_setopt(e, CURLOPT_POST, 1L);
	curl_easy_setopt(e, CURLOPT_POSTFIELDS, body.data());
	curl_easy_setopt(e, CURLOPT_POSTFIELDSIZE, (long)body.size());
	curl_easy_setopt(e, CURLOPT_WRITEFUNCTION, http_append);
	curl_easy_setopt(e, CURLOPT_WRITEDATA, &answer);
	curl_easy_setopt(e, CURLOPT_NOPROGRESS, 0L);
	curl_easy_setopt(e, CURLOPT_XFERINFOFUNCTION, http_progress);
	curl_easy_setopt(e, CURLOPT_XFERINFODATA, (void *)&cancelled);

	CURLcode rc = curl_easy_perform(e);
	long code = 0;
	curl_easy_getinfo(e, CURLINFO_RESPONSE_CODE, &code);
	curl_slist_free_all(list);
	curl_easy_cleanup(e);

	if (rc != CURLE_OK)
	{
		cdm_info("license request failed: %s\n", curl_easy_strerror(rc));
		return false;
	}
	if (code != 200)
	{
		cdm_info("license request failed: HTTP %ld %.200s\n", code, answer.c_str());
		return false;
	}
	return true;
}

/* some servers wrap the license: { "license": "<base64>" } */
static void unwrap_license(std::string &answer)
{
	if (answer.empty() || answer[0] != '{')
		return;
	size_t p = answer.find("\"license\"");
	if (p == std::string::npos || (p = answer.find(':', p)) == std::string::npos ||
	    (p = answer.find('"', p)) == std::string::npos)
		return;
	size_t end = answer.find('"', ++p);
	if (end == std::string::npos)
		return;
	std::string b64;
	for (; p < end; p++)
		if (answer[p] != '\\')   /* "\/" */
			b64 += answer[p] == '-' ? '+' : answer[p] == '_' ? '/' : answer[p];
	Bytes raw(b64.size() + 4);
	int n = av_base64_decode(raw.data(), b64.c_str(), raw.size());
	if (n > 0)
		answer.assign((const char *)raw.data(), n);
}

/* ***************************** */
/* What the CDM asks of its host */
/* ***************************** */
class CdmBuffer : public cdm::Buffer
{
	Bytes data;
	uint32_t size;
public:
	explicit CdmBuffer(uint32_t capacity) : data(capacity), size(0) {}
	void Destroy() override { delete this; }
	uint32_t Capacity() const override { return data.size(); }
	uint8_t *Data() override { return data.data(); }
	void SetSize(uint32_t s) override { size = s; }
	uint32_t Size() const override { return size; }
};

class CdmBlock : public cdm::DecryptedBlock
{
	cdm::Buffer *buffer;
	int64_t timestamp;
public:
	CdmBlock() : buffer(NULL), timestamp(0) {}
	~CdmBlock() { if (buffer) buffer->Destroy(); }
	void SetDecryptedBuffer(cdm::Buffer *b) override { buffer = b; }
	cdm::Buffer *DecryptedBuffer() override { return buffer; }
	void SetTimestamp(int64_t t) override { timestamp = t; }
	int64_t Timestamp() const override { return timestamp; }
};

/* storage it wants even for temporary sessions; gone with the instance */
class CdmFile : public cdm::FileIO
{
	std::map<std::string, Bytes> &files;
	cdm::FileIOClient *client;
	std::string name;
public:
	CdmFile(std::map<std::string, Bytes> &f, cdm::FileIOClient *c) : files(f), client(c) {}
	void Open(const char *n, uint32_t size) override
	{
		name.assign(n, size);
		client->OnOpenComplete(cdm::FileIOClient::Status::kSuccess);
	}
	void Read() override
	{
		Bytes &d = files[name];
		client->OnReadComplete(cdm::FileIOClient::Status::kSuccess, d.data(), d.size());
	}
	void Write(const uint8_t *data, uint32_t size) override
	{
		files[name].assign(data, data + size);
		client->OnWriteComplete(cdm::FileIOClient::Status::kSuccess);
	}
	void Close() override { delete this; }
};

struct ContainerDrmCdm_s : public cdm::Host_10
{
	typedef std::chrono::steady_clock Clock;

	struct Message
	{
		std::string session;
		std::string body;
	};

	cdm::ContentDecryptionModule_10 *cdm = NULL;
	/* every call into the CDM; its callbacks come on the calling thread */
	std::recursive_mutex cdm_lock;

	std::string license_url;
	std::vector<std::string> headers;
	Cancel cancelled = { NULL, NULL };

	/* what the callbacks report */
	std::mutex lock;
	std::condition_variable cond;
	std::vector<Message> messages;
	std::map<std::string, int> usable;      /* session -> usable keys */
	uint32_t promise = 0;
	uint32_t rejected = 0;                  /* the last promise that was */
	std::string new_session;

	std::mutex timer_lock;
	std::condition_variable timer_cond;
	std::multimap<Clock::time_point, void *> timers;
	bool quit = false;
	std::thread timer_thread;

	std::map<std::string, Bytes> files;
	std::vector<std::string> sessions;
	Bytes block;
	uint32_t failures = 0;

	static void *host(int version, void *self)
	{
		return version == cdm::Host_10::kVersion ? static_cast<cdm::Host_10 *>((ContainerDrmCdm_s *)self) : NULL;
	}

	bool takeMessage(const std::string &session, std::string &body)
	{
		for (size_t i = 0; i < messages.size(); i++)
		{
			if (messages[i].session != session)
				continue;
			body = messages[i].body;
			messages.erase(messages.begin() + i);
			return true;
		}
		return false;
	}

	/* posts a message of the CDM and hands it the answer; a promise that is
	 * rejected is reported by its callback */
	bool answerMessage(const std::string &session, const std::string &body, uint32_t &id)
	{
		std::string answer;

		if (!http_post(license_url, headers, body, cancelled, answer))
			return false;
		unwrap_license(answer);
		std::lock_guard<std::recursive_mutex> c(cdm_lock);
		id = ++promise;
		cdm->UpdateSession(id, session.data(), session.size(), (const uint8_t *)answer.data(), answer.size());
		return true;
	}

	/* a session for one pssh box, true once it has a usable key */
	bool openSession(const Bytes &box)
	{
		uint32_t id;
		std::string session, body;
		{
			std::lock_guard<std::recursive_mutex> c(cdm_lock);
			id = ++promise;
			new_session.clear();
			cdm->CreateSessionAndGenerateRequest(id, cdm::kTemporary, cdm::kCenc, box.data(), box.size());
		}
		{
			std::unique_lock<std::mutex> l(lock);
			cond.wait_for(l, std::chrono::milliseconds(CDM_WAIT_MS), [&] {
				return rejected == id || (!new_session.empty() && !messages.empty());
			});
			session = new_session;
			if (rejected == id || session.empty() || !takeMessage(session, body))
			{
				cdm_info("the CDM made no license request\n");
				return false;
			}
		}
		sessions.push_back(session);

		for (int round = 0; round < CDM_MAX_ROUNDS; round++)
		{
			if (!answerMessage(session, body, id))
				return false;
			std::unique_lock<std::mutex> l(lock);
			body.clear();
			cond.wait_for(l, std::chrono::milliseconds(CDM_WAIT_MS), [&] {
				return rejected == id || usable[session] > 0 || takeMessage(session, body);
			});
			if (usable[session] > 0)
				return true;
			if (body.empty())
				break;
		}
		cdm_info("the license holds no usable key\n");
		return false;
	}

	/* timers of the CDM, and the license renewals they lead to */
	void runTimers()
	{
		std::unique_lock<std::mutex> l(timer_lock);

		while (!quit)
		{
			if (timers.empty())
			{
				timer_cond.wait(l);
				continue;
			}
			Clock::time_point due = timers.begin()->first;
			if (due > Clock::now())
			{
				timer_cond.wait_until(l, due);
				continue;
			}
			void *context = timers.begin()->second;
			timers.erase(timers.begin());
			l.unlock();
			{
				std::lock_guard<std::recursive_mutex> c(cdm_lock);
				cdm->TimerExpired(context);
			}
			renew();
			l.lock();
		}
	}

	/* requests while playing; openSession() takes its own ones */
	std::vector<Message> renewals;

	void renew()
	{
		std::vector<Message> todo;
		{
			std::lock_guard<std::mutex> g(lock);
			todo.swap(renewals);
		}
		for (size_t i = 0; i < todo.size(); i++)
		{
			uint32_t id;
			cdm_info("renewing a license\n");
			answerMessage(todo[i].session, todo[i].body, id);
		}
	}

	~ContainerDrmCdm_s()
	{
		if (timer_thread.joinable())
		{
			{
				std::lock_guard<std::mutex> l(timer_lock);
				quit = true;
			}
			timer_cond.notify_all();
			timer_thread.join();
		}
		if (cdm)
		{
			std::lock_guard<std::recursive_mutex> c(cdm_lock);
			for (size_t i = 0; i < sessions.size(); i++)
				cdm->CloseSession(++promise, sessions[i].data(), sessions[i].size());
			cdm->Destroy();
		}
	}

	/* cdm::Host_10 */
	cdm::Buffer *Allocate(uint32_t capacity) override { return new CdmBuffer(capacity); }
	void SetTimer(int64_t delay_ms, void *context) override
	{
		{
			std::lock_guard<std::mutex> l(timer_lock);
			timers.insert(std::make_pair(Clock::now() + std::chrono::milliseconds(delay_ms), context));
		}
		timer_cond.notify_all();
	}
	cdm::Time GetCurrentWallTime() override
	{
		struct timespec t;
		clock_gettime(CLOCK_REALTIME, &t);
		return t.tv_sec + t.tv_nsec / 1e9;
	}
	void OnInitialized(bool success) override
	{
		if (!success)
			cdm_info("the CDM did not initialise\n");
	}
	void OnResolveKeyStatusPromise(uint32_t, cdm::KeyStatus) override {}
	void OnResolveNewSessionPromise(uint32_t, const char *id, uint32_t size) override
	{
		std::lock_guard<std::mutex> l(lock);
		new_session.assign(id, size);
		cond.notify_all();
	}
	void OnResolvePromise(uint32_t) override {}
	void OnRejectPromise(uint32_t id, cdm::Exception e, uint32_t code, const char *msg, uint32_t size) override
	{
		std::lock_guard<std::mutex> l(lock);
		cdm_info("the CDM refuses (%u/%u): %.*s\n", (unsigned)e, (unsigned)code, (int)size, msg);
		rejected = id;
		cond.notify_all();
	}
	void OnSessionMessage(const char *id, uint32_t id_size, cdm::MessageType type, const char *msg, uint32_t size) override
	{
		std::lock_guard<std::mutex> l(lock);
		Message m;
		m.session.assign(id, id_size);
		m.body.assign(msg, size);
		if (type == cdm::kLicenseRequest || type == cdm::kIndividualizationRequest)
			messages.push_back(m);
		else if (type == cdm::kLicenseRenewal)
			renewals.push_back(m);
		cond.notify_all();
	}
	void OnSessionKeysChange(const char *id, uint32_t id_size, bool, const cdm::KeyInformation *keys, uint32_t count) override
	{
		std::lock_guard<std::mutex> l(lock);
		int n = 0;
		for (uint32_t i = 0; i < count; i++)
			if (keys[i].status == cdm::kUsable)
				n++;
		usable[std::string(id, id_size)] = n;
		cdm_info("%u key(s) in the license, %d usable\n", (unsigned)count, n);
		cond.notify_all();
	}
	void OnExpirationChange(const char *, uint32_t, cdm::Time) override {}
	void OnSessionClosed(const char *, uint32_t) override {}
	void SendPlatformChallenge(const char *, uint32_t, const char *, uint32_t) override
	{
		cdm::PlatformChallengeResponse none = {};
		cdm->OnPlatformChallengeResponse(none);
	}
	void EnableOutputProtection(uint32_t) override {}
	/* HDMI, HDCP is not known to be on */
	void QueryOutputProtectionStatus() override
	{
		cdm->OnQueryOutputProtectionStatus(cdm::kQuerySucceeded, cdm::kLinkTypeHDMI, cdm::kProtectionNone);
	}
	void OnDeferredInitializationDone(cdm::StreamType, cdm::Status) override {}
	cdm::FileIO *CreateFileIO(cdm::FileIOClient *client) override { return new CdmFile(files, client); }
	void RequestStorageId(uint32_t version) override { cdm->OnStorageId(version, NULL, 0); }
};

/* ***************************** */
/* pssh boxes                    */
/* ***************************** */
static void put_be32(Bytes &v, uint32_t x)
{
	for (int s = 24; s >= 0; s -= 8)
		v.push_back(x >> s);
}

static void add_box(std::vector<Bytes> &boxes, const Bytes &box)
{
	if (std::find(boxes.begin(), boxes.end(), box) == boxes.end())
		boxes.push_back(box);
}

/* the Widevine boxes ffmpeg read from the init segments, each once */
static void stream_boxes(AVFormatContext *ctx, std::vector<Bytes> &boxes)
{
	for (unsigned i = 0; i < ctx->nb_streams; i++)
	{
		const AVCodecParameters *par = ctx->streams[i]->codecpar;
		const AVPacketSideData *sd = av_packet_side_data_get(par->coded_side_data, par->nb_coded_side_data,
			AV_PKT_DATA_ENCRYPTION_INIT_INFO);
		if (!sd)
			continue;
		AVEncryptionInitInfo *info = av_encryption_init_info_get_side_data(sd->data, sd->size);
		for (AVEncryptionInitInfo *e = info; e; e = e->next)
		{
			if (e->system_id_size != 16 || memcmp(e->system_id, WIDEVINE_SYSTEM_ID, 16))
				continue;
			bool v1 = e->num_key_ids > 0;
			Bytes box;
			put_be32(box, 32 + (v1 ? 4 + e->num_key_ids * e->key_id_size : 0) + e->data_size);
			box.insert(box.end(), { 'p', 's', 's', 'h' });
			put_be32(box, v1 ? 0x01000000 : 0);
			box.insert(box.end(), e->system_id, e->system_id + 16);
			if (v1)
			{
				put_be32(box, e->num_key_ids);
				for (uint32_t k = 0; k < e->num_key_ids; k++)
					box.insert(box.end(), e->key_ids[k], e->key_ids[k] + e->key_id_size);
			}
			put_be32(box, e->data_size);
			box.insert(box.end(), e->data, e->data + e->data_size);
			add_box(boxes, box);
		}
		av_encryption_init_info_free(info);
	}
}

static void manifest_box(void *boxes, const uint8_t *box, size_t size)
{
	add_box(*(std::vector<Bytes> *)boxes, Bytes(box, box + size));
}

/* ***************************** */
/* Functions                     */
/* ***************************** */
int32_t container_drm_cdm_present(void)
{
	return access(cdm_path(CDM_LIBRARY).c_str(), R_OK) == 0;
}

int32_t container_drm_cdm_open(ContainerDrmCdm_t **out, AVFormatContext *ctx, const char *uri,
                               const char *params, int32_t (*cancelled)(void *), void *opaque)
{
	char *url = NULL, **lines = NULL;
	size_t n_lines = 0;

	*out = NULL;

	if (!ctx || container_drmhandler_license_params(params, &url, &lines, &n_lines) < 0)
		return -1;

	ContainerDrmCdm_t *c = new ContainerDrmCdm_t;
	c->license_url = url;
	c->cancelled.cb = cancelled;
	c->cancelled.opaque = opaque;
	for (size_t i = 0; i < n_lines; i++)
	{
		c->headers.push_back(lines[i]);
		free(lines[i]);
	}
	free(lines);
	free(url);

	std::vector<Bytes> boxes;
	stream_boxes(ctx, boxes);
	if (boxes.empty())
		container_drmhandler_widevine_boxes(uri, manifest_box, &boxes);
	if (boxes.empty())
	{
		cdm_info("no Widevine pssh box, taking the stream as a clear one\n");
		delete c;
		return 0;
	}

	CreateCdm_t create = cdm_module();
	if (create)
		c->cdm = (cdm::ContentDecryptionModule_10 *)create(cdm::ContentDecryptionModule_10::kVersion,
			KEY_SYSTEM, strlen(KEY_SYSTEM), ContainerDrmCdm_s::host, c);
	if (!c->cdm)
	{
		cdm_info("no CDM of interface 10\n");
		delete c;
		return -1;
	}
	c->timer_thread = std::thread(&ContainerDrmCdm_s::runTimers, c);
	{
		std::lock_guard<std::recursive_mutex> l(c->cdm_lock);
		c->cdm->Initialize(false, false, false);
	}

	int opened = 0;
	for (size_t i = 0; i < boxes.size() && i < CDM_MAX_SESSIONS; i++)
	{
		if (c->cancelled())
			break;
		opened += c->openSession(boxes[i]) ? 1 : 0;
	}
	cdm_info("%d of %zu pssh box(es) licensed\n", opened, boxes.size());
	if (!opened)
	{
		delete c;
		return -1;
	}
	*out = c;
	return 1;
}

int32_t container_drm_cdm_decrypt(ContainerDrmCdm_t *c, AVPacket *pkt)
{
	size_t size = 0;
	uint8_t *side = av_packet_get_side_data(pkt, AV_PKT_DATA_ENCRYPTION_INFO, &size);

	if (!side)
		return 0;

	AVEncryptionInfo *info = av_encryption_info_get_side_data(side, size);
	if (!info)
		return -1;

	/* the encrypted parts of the sample, all of it without subsamples */
	std::vector<std::pair<uint32_t, uint32_t> > parts;
	uint64_t end = 0;
	for (uint32_t i = 0; i < info->subsample_count; i++)
	{
		end += info->subsamples[i].bytes_of_clear_data;
		if (info->subsamples[i].bytes_of_protected_data)
			parts.push_back(std::make_pair((uint32_t)end, (uint32_t)info->subsamples[i].bytes_of_protected_data));
		end += info->subsamples[i].bytes_of_protected_data;
	}
	if (!info->subsample_count)
	{
		parts.push_back(std::make_pair(0u, (uint32_t)pkt->size));
		end = pkt->size;
	}

	bool cbcs = info->scheme == MKBETAG('c', 'b', 'c', 's');
	cdm::Status status = cdm::kSuccess;
	bool ok = end <= (uint64_t)pkt->size && info->iv_size <= 16 &&
	          (cbcs || info->scheme == MKBETAG('c', 'e', 'n', 'c')) && av_packet_make_writable(pkt) >= 0;
	uint8_t iv[16] = { 0 };
	if (ok)
		memcpy(iv, info->iv, info->iv_size);

	/* the CDM decrypts only a single subsample without clear bytes: the parts
	 * of a cenc sample go to it as one block, those of a cbcs sample one by
	 * one, as inputstream.adaptive does it */
	for (size_t first = 0; ok && first < parts.size();)
	{
		size_t last = cbcs ? first + 1 : parts.size();
		c->block.clear();
		for (size_t i = first; i < last; i++)
			c->block.insert(c->block.end(), pkt->data + parts[i].first, pkt->data + parts[i].first + parts[i].second);

		cdm::SubsampleEntry whole = { 0, (uint32_t)c->block.size() };
		cdm::InputBuffer_2 in = {};
		in.data = c->block.data();
		in.data_size = c->block.size();
		in.encryption_scheme = cbcs ? cdm::EncryptionScheme::kCbcs : cdm::EncryptionScheme::kCenc;
		in.key_id = info->key_id;
		in.key_id_size = info->key_id_size;
		in.iv = iv;
		in.iv_size = sizeof(iv);
		in.subsamples = &whole;
		in.num_subsamples = 1;
		in.pattern = { info->crypt_byte_block, info->skip_byte_block };
		in.timestamp = pkt->pts;

		CdmBlock out;
		{
			std::lock_guard<std::recursive_mutex> l(c->cdm_lock);
			status = c->cdm->Decrypt(in, &out);
		}
		cdm::Buffer *b = out.DecryptedBuffer();
		ok = status == cdm::kSuccess && b && b->Size() == c->block.size();
		if (!ok)
			break;
		const uint8_t *clear = b->Data();
		for (size_t i = first; i < last; i++)
		{
			memcpy(pkt->data + parts[i].first, clear, parts[i].second);
			clear += parts[i].second;
		}
		first = last;
	}
	av_encryption_info_free(info);

	if (!ok)
	{
		/* a track without a license fails with every packet */
		if (c->failures++ < 5)
			cdm_info("a packet of stream %d does not decrypt, status %u%s\n", pkt->stream_index,
			         (unsigned)status, status == cdm::kNoKey ? " (no key)" : "");
		return -1;
	}
	av_packet_side_data_remove(pkt->side_data, &pkt->side_data_elems, AV_PKT_DATA_ENCRYPTION_INFO);
	return 0;
}

void container_drm_cdm_close(ContainerDrmCdm_t *c)
{
	delete c;
}
