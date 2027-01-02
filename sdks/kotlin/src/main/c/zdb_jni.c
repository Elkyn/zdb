#include <jni.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "zdb.h"

static ZdbStatus normalize_status(ZdbStatus status) {
    return (ZdbStatus)((uint16_t)status);
}

static ZdbHandle* handle_from_jlong(jlong h) {
    return (ZdbHandle*)(intptr_t)h;
}

static jlong jlong_from_handle(ZdbHandle* h) {
    return (jlong)(intptr_t)h;
}

static void throw_zdb_exception(JNIEnv* env, ZdbStatus status, const char* msg) {
    if ((*env)->ExceptionCheck(env)) {
        return;
    }
    jclass ex_cls = (*env)->FindClass(env, "dev/zdb/ZdbException");
    if (ex_cls == NULL) {
        (*env)->ExceptionClear(env);
        ex_cls = (*env)->FindClass(env, "java/lang/RuntimeException");
        if (ex_cls != NULL) {
            (*env)->ThrowNew(env, ex_cls, msg != NULL ? msg : "ZDB native error");
            (*env)->DeleteLocalRef(env, ex_cls);
        }
        return;
    }

    jmethodID ctor = (*env)->GetMethodID(env, ex_cls, "<init>", "(ILjava/lang/String;)V");
    if (ctor != NULL) {
        jstring jmsg = (*env)->NewStringUTF(env, msg != NULL ? msg : "ZDB native error");
        if (jmsg != NULL) {
            jthrowable ex_obj = (jthrowable)(*env)->NewObject(env, ex_cls, ctor, (jint)status, jmsg);
            if (ex_obj != NULL) {
                (*env)->Throw(env, ex_obj);
                (*env)->DeleteLocalRef(env, ex_obj);
            }
            (*env)->DeleteLocalRef(env, jmsg);
        }
    } else {
        (*env)->ExceptionClear(env);
        (*env)->ThrowNew(env, ex_cls, msg != NULL ? msg : "ZDB native error");
    }
    (*env)->DeleteLocalRef(env, ex_cls);
}

/* JNI's modified UTF-8 represents a supplementary character as two
 * surrogates. Native keys and file names use standard UTF-8. Do not
 * substitute replacement characters or truncate at an embedded NUL. */
static char* copy_utf8(JNIEnv* env, jstring input, size_t limit) {
    jsize units = (*env)->GetStringLength(env, input);
    if (units < 0 || (size_t)units > limit) {
        throw_zdb_exception(env, ZDB_STATUS_INVALID_ARGUMENT, "String exceeds the byte limit");
        return NULL;
    }
    size_t capacity = (size_t)units * 3;
    if (capacity > limit) capacity = limit;
    char* out = malloc(capacity + 1);
    if (out == NULL) {
        throw_zdb_exception(env, ZDB_STATUS_INTERNAL_ERROR, "Could not allocate string");
        return NULL;
    }
    const jchar* str = (*env)->GetStringChars(env, input, NULL);
    if (str == NULL) {
        free(out);
        if (!(*env)->ExceptionCheck(env)) {
            throw_zdb_exception(env, ZDB_STATUS_INTERNAL_ERROR, "Could not read string");
        }
        return NULL;
    }
    size_t at = 0;
    for (jsize i = 0; i < units; ++i) {
        uint32_t cp = str[i];
        if (cp == 0) goto invalid;
        if (cp >= 0xd800 && cp <= 0xdfff) {
            if (cp >= 0xdc00 || i + 1 == units) goto invalid;
            uint32_t trail = str[++i];
            if (trail < 0xdc00 || trail > 0xdfff) goto invalid;
            cp = 0x10000 + ((cp - 0xd800) << 10) + (trail - 0xdc00);
        }
        size_t width = cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
        if (width > capacity - at) goto invalid;
        if (width == 1) {
            out[at++] = (char)cp;
            continue;
        }
        for (size_t k = width - 1; k > 0; --k) {
            out[at + k] = (char)(0x80 | (cp & 0x3f));
            cp >>= 6;
        }
        out[at] = (char)((width == 2 ? 0xc0 : width == 3 ? 0xe0 : 0xf0) | cp);
        at += width;
    }
    (*env)->ReleaseStringChars(env, input, str);
    out[at] = 0;
    return out;
invalid:
    (*env)->ReleaseStringChars(env, input, str);
    free(out);
    throw_zdb_exception(env, ZDB_STATUS_INVALID_ARGUMENT, "Invalid Unicode, embedded NUL or oversized UTF-8");
    return NULL;
}

static jbyteArray zdb_buffer_to_jbytearray_and_free(JNIEnv* env, ZdbBuffer* buf) {
    if (buf == NULL) {
        return NULL;
    }
    jsize out_len = (jsize)buf->len;
    jbyteArray arr = (*env)->NewByteArray(env, out_len);
    if (arr != NULL && out_len > 0 && buf->ptr != NULL) {
        (*env)->SetByteArrayRegion(env, arr, 0, out_len, (const jbyte*)buf->ptr);
    }
    zdb_buffer_free(buf);
    return arr;
}

static jbyteArray handle_wire_buffer_result(
    JNIEnv* env,
    ZdbStatus status,
    ZdbBuffer* buf,
    const char* fallback_msg
) {
    if (buf->ptr != NULL && buf->len > 0) {
        return zdb_buffer_to_jbytearray_and_free(env, buf);
    }
    zdb_buffer_free(buf);
    if (status != ZDB_STATUS_OK) {
        throw_zdb_exception(env, status, fallback_msg);
        return NULL;
    }
    return (*env)->NewByteArray(env, 0);
}

JNIEXPORT jint JNICALL Java_dev_zdb_ZdbNative_nativeAbiVersion(JNIEnv* env, jclass cls) {
    (void)env;
    (void)cls;
    return (jint)zdb_abi_version();
}

JNIEXPORT jlong JNICALL Java_dev_zdb_ZdbNative_nativeOpen(
    JNIEnv* env,
    jclass cls,
    jstring data_dir,
    jstring config_json_or_null
) {
    (void)cls;
    if (data_dir == NULL) {
        throw_zdb_exception(env, ZDB_STATUS_INVALID_ARGUMENT, "dataDir must not be null");
        return 0;
    }

    char* dir_utf = copy_utf8(env, data_dir, 65536);
    if (dir_utf == NULL) {
        return 0;
    }

    char* cfg_utf = NULL;
    if (config_json_or_null != NULL) {
        cfg_utf = copy_utf8(env, config_json_or_null, 65536);
        if (cfg_utf == NULL) {
            free(dir_utf);
            return 0;
        }
    }

    ZdbHandle* handle = NULL;
    ZdbStatus status = normalize_status(zdb_open(dir_utf, cfg_utf, &handle));

    if (cfg_utf != NULL) {
        free(cfg_utf);
    }
    free(dir_utf);

    if (status != ZDB_STATUS_OK || handle == NULL) {
        throw_zdb_exception(env, status, "zdb_open failed");
        return 0;
    }
    return jlong_from_handle(handle);
}

JNIEXPORT void JNICALL Java_dev_zdb_ZdbNative_nativeClose(JNIEnv* env, jclass cls, jlong handle) {
    (void)env;
    (void)cls;
    ZdbHandle* h = handle_from_jlong(handle);
    if (h != NULL) {
        zdb_close(h);
    }
}

typedef struct {
    jbyteArray source;
    jbyte *bytes;
    size_t len;
} AuthBytes;

static int take_auth(JNIEnv *env, jbyteArray source, AuthBytes *auth) {
    *auth = (AuthBytes){.source = source};
    if (!source) return 1;
    jsize len = (*env)->GetArrayLength(env, source);
    if (len <= 0 || len > 65536) {
        throw_zdb_exception(env, ZDB_STATUS_INVALID_ARGUMENT, "auth context must contain 1 to 65536 bytes");
        return 0;
    }
    auth->len = (size_t)len;
    auth->bytes = (*env)->GetByteArrayElements(env, source, NULL);
    return auth->bytes != NULL;
}

static void release_auth(JNIEnv *env, AuthBytes auth) {
    if (auth.bytes) (*env)->ReleaseByteArrayElements(env, auth.source, auth.bytes, JNI_ABORT);
}

JNIEXPORT jbyteArray JNICALL Java_dev_zdb_ZdbNative_nativeValidateAuth(
    JNIEnv *env, jclass cls, jlong handle, jbyteArray identity
) {
    (void)cls;
    AuthBytes auth;
    if (!take_auth(env, identity, &auth)) return NULL;
    ZdbBuffer out = {0};
    ZdbStatus status = normalize_status(zdb_validate_auth(
        handle_from_jlong(handle), (const uint8_t*)auth.bytes, auth.len, &out));
    release_auth(env, auth);
    return handle_wire_buffer_result(env, status, &out, "auth validation failed");
}

typedef ZdbStatus (*WireCall)(ZdbHandle*, const uint8_t*, size_t, const uint8_t*, size_t, ZdbBuffer*);

static jbyteArray execute_wire(
    JNIEnv *env, jlong handle, jbyteArray request, jbyteArray identity, WireCall call
) {
    ZdbHandle *h = handle_from_jlong(handle);
    if (!h || !request || (*env)->GetArrayLength(env, request) > 16777216) {
        throw_zdb_exception(env, ZDB_STATUS_INVALID_ARGUMENT, "invalid handle or wire request");
        return NULL;
    }
    AuthBytes auth;
    if (!take_auth(env, identity, &auth)) return NULL;
    jsize len = (*env)->GetArrayLength(env, request);
    jbyte *bytes = (*env)->GetByteArrayElements(env, request, NULL);
    if (!bytes) {
        release_auth(env, auth);
        return NULL;
    }
    ZdbBuffer out = {0};
    ZdbStatus status = normalize_status(call(h, (const uint8_t*)bytes, (size_t)len,
                                             (const uint8_t*)auth.bytes, auth.len, &out));
    (*env)->ReleaseByteArrayElements(env, request, bytes, JNI_ABORT);
    release_auth(env, auth);
    return handle_wire_buffer_result(env, status, &out, "embedded request failed");
}

JNIEXPORT jbyteArray JNICALL Java_dev_zdb_ZdbNative_nativeMutateAuth(
    JNIEnv *env, jclass cls, jlong handle, jbyteArray request, jbyteArray identity
) {
    (void)cls;
    return execute_wire(env, handle, request, identity, zdb_mutate_auth);
}

JNIEXPORT jbyteArray JNICALL Java_dev_zdb_ZdbNative_nativeMutate(
    JNIEnv *env, jclass cls, jlong handle, jbyteArray request
) {
    return Java_dev_zdb_ZdbNative_nativeMutateAuth(env, cls, handle, request, NULL);
}

JNIEXPORT jbyteArray JNICALL Java_dev_zdb_ZdbNative_nativeQueryAuth(
    JNIEnv *env, jclass cls, jlong handle, jbyteArray request, jbyteArray identity
) {
    (void)cls;
    return execute_wire(env, handle, request, identity, zdb_query_auth);
}

JNIEXPORT jbyteArray JNICALL Java_dev_zdb_ZdbNative_nativeQuery(
    JNIEnv *env, jclass cls, jlong handle, jbyteArray request
) {
    return Java_dev_zdb_ZdbNative_nativeQueryAuth(env, cls, handle, request, NULL);
}

JNIEXPORT jbyteArray JNICALL Java_dev_zdb_ZdbNative_nativeExplainAuth(
    JNIEnv *env, jclass cls, jlong handle, jbyteArray request, jbyteArray identity
) {
    (void)cls;
    return execute_wire(env, handle, request, identity, zdb_explain_auth);
}

JNIEXPORT jbyteArray JNICALL Java_dev_zdb_ZdbNative_nativeExplain(
    JNIEnv *env, jclass cls, jlong handle, jbyteArray request
) {
    return Java_dev_zdb_ZdbNative_nativeExplainAuth(env, cls, handle, request, NULL);
}

JNIEXPORT jbyteArray JNICALL Java_dev_zdb_ZdbNative_nativeGet(
    JNIEnv* env,
    jclass cls,
    jlong handle,
    jstring path,
    jbyteArray auth_ctx_or_null
) {
    (void)cls;
    ZdbHandle* h = handle_from_jlong(handle);
    if (h == NULL || path == NULL) {
        throw_zdb_exception(env, ZDB_STATUS_INVALID_ARGUMENT, "invalid handle or path");
        return NULL;
    }

    char* path_utf = copy_utf8(env, path, 65536);
    if (path_utf == NULL) {
        return NULL;
    }

    AuthBytes auth;
    if (!take_auth(env, auth_ctx_or_null, &auth)) {
        free(path_utf);
        return NULL;
    }
    ZdbBuffer out = {0};
    ZdbStatus status = normalize_status(zdb_get(h, path_utf, (const uint8_t*)auth.bytes, auth.len, &out));
    release_auth(env, auth);
    free(path_utf);

    if (status != ZDB_STATUS_OK) {
        zdb_buffer_free(&out);
        throw_zdb_exception(env, status, "zdb_get failed");
        return NULL;
    }

    return zdb_buffer_to_jbytearray_and_free(env, &out);
}

JNIEXPORT jint JNICALL Java_dev_zdb_ZdbNative_nativeRegisterIndex(
    JNIEnv* env,
    jclass cls,
    jlong handle,
    jbyteArray def_wire_or_json
) {
    (void)cls;
    ZdbHandle* h = handle_from_jlong(handle);
    if (h == NULL || def_wire_or_json == NULL) {
        return (jint)ZDB_STATUS_INVALID_ARGUMENT;
    }

    jsize def_len = (*env)->GetArrayLength(env, def_wire_or_json);
    jbyte* def_bytes = (*env)->GetByteArrayElements(env, def_wire_or_json, NULL);
    if (def_bytes == NULL) {
        return (jint)ZDB_STATUS_INTERNAL_ERROR;
    }

    ZdbStatus status = normalize_status(zdb_register_index(h, (const uint8_t*)def_bytes, (size_t)def_len));
    (*env)->ReleaseByteArrayElements(env, def_wire_or_json, def_bytes, JNI_ABORT);
    return (jint)status;
}

JNIEXPORT jint JNICALL Java_dev_zdb_ZdbNative_nativeRegisterPolicy(
    JNIEnv* env,
    jclass cls,
    jlong handle,
    jstring pattern,
    jstring rules_json
) {
    (void)cls;
    ZdbHandle* h = handle_from_jlong(handle);
    if (h == NULL || pattern == NULL || rules_json == NULL) {
        return (jint)ZDB_STATUS_INVALID_ARGUMENT;
    }

    char* pat_utf = copy_utf8(env, pattern, 65536);
    if (pat_utf == NULL) {
        return (jint)ZDB_STATUS_INTERNAL_ERROR;
    }
    char* rules_utf = copy_utf8(env, rules_json, 65536);
    if (rules_utf == NULL) {
        free(pat_utf);
        return (jint)ZDB_STATUS_INTERNAL_ERROR;
    }

    ZdbStatus status = normalize_status(zdb_register_policy(h, pat_utf, rules_utf));

    free(rules_utf);
    free(pat_utf);
    return (jint)status;
}

JNIEXPORT jbyteArray JNICALL Java_dev_zdb_ZdbNative_nativePullChangesChecked(
    JNIEnv* env,
    jclass cls,
    jlong handle,
    jstring partition_id,
    jlong after_rev,
    jlong ordinal,
    jboolean has_epoch,
    jlong epoch,
    jbyteArray identity
) {
    (void)cls;
    ZdbHandle* h = handle_from_jlong(handle);
    /* -1 is the unsigned start-of-journal sentinel shared with the C API. */
    if (h == NULL || partition_id == NULL || after_rev < -1 || ordinal < 0 ||
        ordinal > UINT32_MAX || (has_epoch && epoch < 0)) {
        throw_zdb_exception(env, ZDB_STATUS_INVALID_ARGUMENT, "invalid handle, partitionId, revision, ordinal or epoch");
        return NULL;
    }

    char* pid_utf = copy_utf8(env, partition_id, 256);
    if (pid_utf == NULL) {
        return NULL;
    }

    AuthBytes auth;
    if (!take_auth(env, identity, &auth)) {
        free(pid_utf);
        return NULL;
    }
    uint64_t expected = (uint64_t)epoch;
    ZdbBuffer out = {0};
    ZdbStatus status = normalize_status(zdb_pull_changes_checked(
        h, pid_utf, (uint64_t)after_rev, (uint32_t)ordinal, has_epoch ? &expected : NULL,
        (const uint8_t*)auth.bytes, auth.len, &out));
    release_auth(env, auth);
    free(pid_utf);

    return handle_wire_buffer_result(env, status, &out, "zdb_pull_changes failed");
}

JNIEXPORT jbyteArray JNICALL Java_dev_zdb_ZdbNative_nativePullChangesCursor(
    JNIEnv *env, jclass cls, jlong handle, jstring partition_id, jlong after_rev, jlong ordinal
) {
    return Java_dev_zdb_ZdbNative_nativePullChangesChecked(
        env, cls, handle, partition_id, after_rev, ordinal, JNI_FALSE, 0, NULL);
}

JNIEXPORT jbyteArray JNICALL Java_dev_zdb_ZdbNative_nativePullChanges(
    JNIEnv* env,
    jclass cls,
    jlong handle,
    jstring partition_id,
    jlong after_rev
) {
    return Java_dev_zdb_ZdbNative_nativePullChangesCursor(env, cls, handle, partition_id, after_rev, UINT32_MAX);
}

JNIEXPORT jstring JNICALL Java_dev_zdb_ZdbNative_nativeStatsJson(
    JNIEnv* env,
    jclass cls,
    jlong handle
) {
    (void)cls;
    ZdbHandle* h = handle_from_jlong(handle);
    if (h == NULL) {
        throw_zdb_exception(env, ZDB_STATUS_INVALID_ARGUMENT, "invalid handle");
        return NULL;
    }

    ZdbBuffer out = {0};
    ZdbStatus status = normalize_status(zdb_stats_json(h, &out));
    if (status != ZDB_STATUS_OK) {
        zdb_buffer_free(&out);
        throw_zdb_exception(env, status, "zdb_stats_json failed");
        return NULL;
    }

    char* tmp = (char*)malloc(out.len + 1);
    if (tmp == NULL) {
        zdb_buffer_free(&out);
        throw_zdb_exception(env, ZDB_STATUS_INTERNAL_ERROR, "out of memory");
        return NULL;
    }
    if (out.len > 0 && out.ptr != NULL) {
        memcpy(tmp, out.ptr, out.len);
    }
    tmp[out.len] = '\0';
    zdb_buffer_free(&out);

    jstring res = (*env)->NewStringUTF(env, tmp);
    free(tmp);
    return res;
}

JNIEXPORT jint JNICALL Java_dev_zdb_ZdbNative_nativeValueCompare(
    JNIEnv* env,
    jclass cls,
    jbyteArray a_enc,
    jbyteArray b_enc
) {
    (void)cls;
    if (a_enc == NULL || b_enc == NULL) {
        throw_zdb_exception(env, ZDB_STATUS_INVALID_ARGUMENT, "encoded values must not be null");
        return 0;
    }

    jsize a_len = (*env)->GetArrayLength(env, a_enc);
    jsize b_len = (*env)->GetArrayLength(env, b_enc);
    jbyte* a_bytes = (*env)->GetByteArrayElements(env, a_enc, NULL);
    if (a_bytes == NULL) {
        return 0;
    }
    jbyte* b_bytes = (*env)->GetByteArrayElements(env, b_enc, NULL);
    if (b_bytes == NULL) {
        (*env)->ReleaseByteArrayElements(env, a_enc, a_bytes, JNI_ABORT);
        return 0;
    }

    int32_t cmp = 0;
    ZdbStatus status = normalize_status(zdb_value_compare(
        (const uint8_t*)a_bytes,
        (size_t)a_len,
        (const uint8_t*)b_bytes,
        (size_t)b_len,
        &cmp
    ));

    (*env)->ReleaseByteArrayElements(env, b_enc, b_bytes, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, a_enc, a_bytes, JNI_ABORT);

    if (status != ZDB_STATUS_OK) {
        throw_zdb_exception(env, status, "zdb_value_compare failed");
        return 0;
    }
    return (jint)cmp;
}

JNIEXPORT jint JNICALL Java_dev_zdb_ZdbNative_nativeBucketFnv1a(
    JNIEnv* env,
    jclass cls,
    jbyteArray id_bytes,
    jint n
) {
    (void)cls;
    if (id_bytes == NULL || n <= 1) {
        return 0;
    }
    jsize len = (*env)->GetArrayLength(env, id_bytes);
    jbyte* bytes = len > 0 ? (*env)->GetByteArrayElements(env, id_bytes, NULL) : NULL;
    if (len > 0 && bytes == NULL) {
        return 0;
    }

    static const char empty = '\0';
    const char* ptr = bytes != NULL ? (const char*)bytes : &empty;
    uint32_t bucket = zdb_bucket_fnv1a(ptr, (size_t)len, (uint32_t)n);

    if (bytes != NULL) {
        (*env)->ReleaseByteArrayElements(env, id_bytes, bytes, JNI_ABORT);
    }
    return (jint)bucket;
}
