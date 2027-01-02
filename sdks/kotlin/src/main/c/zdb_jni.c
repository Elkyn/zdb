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

    const char* dir_utf = (*env)->GetStringUTFChars(env, data_dir, NULL);
    if (dir_utf == NULL) {
        return 0;
    }

    const char* cfg_utf = NULL;
    if (config_json_or_null != NULL) {
        cfg_utf = (*env)->GetStringUTFChars(env, config_json_or_null, NULL);
        if (cfg_utf == NULL) {
            (*env)->ReleaseStringUTFChars(env, data_dir, dir_utf);
            return 0;
        }
    }

    ZdbHandle* handle = NULL;
    ZdbStatus status = normalize_status(zdb_open(dir_utf, cfg_utf, &handle));

    if (cfg_utf != NULL) {
        (*env)->ReleaseStringUTFChars(env, config_json_or_null, cfg_utf);
    }
    (*env)->ReleaseStringUTFChars(env, data_dir, dir_utf);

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

JNIEXPORT jbyteArray JNICALL Java_dev_zdb_ZdbNative_nativeMutate(
    JNIEnv* env,
    jclass cls,
    jlong handle,
    jbyteArray wire_req
) {
    (void)cls;
    ZdbHandle* h = handle_from_jlong(handle);
    if (h == NULL || wire_req == NULL) {
        throw_zdb_exception(env, ZDB_STATUS_INVALID_ARGUMENT, "invalid handle or wireReq");
        return NULL;
    }

    jsize req_len = (*env)->GetArrayLength(env, wire_req);
    jbyte* req_bytes = (*env)->GetByteArrayElements(env, wire_req, NULL);
    if (req_bytes == NULL) {
        return NULL;
    }

    ZdbBuffer out = {0};
    ZdbStatus status = normalize_status(zdb_mutate(h, (const uint8_t*)req_bytes, (size_t)req_len, &out));
    (*env)->ReleaseByteArrayElements(env, wire_req, req_bytes, JNI_ABORT);

    return handle_wire_buffer_result(env, status, &out, "zdb_mutate failed");
}

JNIEXPORT jbyteArray JNICALL Java_dev_zdb_ZdbNative_nativeQuery(
    JNIEnv* env,
    jclass cls,
    jlong handle,
    jbyteArray wire_req
) {
    (void)cls;
    ZdbHandle* h = handle_from_jlong(handle);
    if (h == NULL || wire_req == NULL) {
        throw_zdb_exception(env, ZDB_STATUS_INVALID_ARGUMENT, "invalid handle or wireReq");
        return NULL;
    }

    jsize req_len = (*env)->GetArrayLength(env, wire_req);
    jbyte* req_bytes = (*env)->GetByteArrayElements(env, wire_req, NULL);
    if (req_bytes == NULL) {
        return NULL;
    }

    ZdbBuffer out = {0};
    ZdbStatus status = normalize_status(zdb_query(h, (const uint8_t*)req_bytes, (size_t)req_len, &out));
    (*env)->ReleaseByteArrayElements(env, wire_req, req_bytes, JNI_ABORT);

    return handle_wire_buffer_result(env, status, &out, "zdb_query failed");
}

JNIEXPORT jbyteArray JNICALL Java_dev_zdb_ZdbNative_nativeExplain(
    JNIEnv* env,
    jclass cls,
    jlong handle,
    jbyteArray wire_req
) {
    (void)cls;
    ZdbHandle* h = handle_from_jlong(handle);
    if (h == NULL || wire_req == NULL) {
        throw_zdb_exception(env, ZDB_STATUS_INVALID_ARGUMENT, "invalid handle or wireReq");
        return NULL;
    }

    jsize req_len = (*env)->GetArrayLength(env, wire_req);
    jbyte* req_bytes = (*env)->GetByteArrayElements(env, wire_req, NULL);
    if (req_bytes == NULL) {
        return NULL;
    }

    ZdbBuffer out = {0};
    ZdbStatus status = normalize_status(zdb_explain(h, (const uint8_t*)req_bytes, (size_t)req_len, &out));
    (*env)->ReleaseByteArrayElements(env, wire_req, req_bytes, JNI_ABORT);

    return handle_wire_buffer_result(env, status, &out, "zdb_explain failed");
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

    const char* path_utf = (*env)->GetStringUTFChars(env, path, NULL);
    if (path_utf == NULL) {
        return NULL;
    }

    jbyte* auth_bytes = NULL;
    jsize auth_len = 0;
    if (auth_ctx_or_null != NULL) {
        auth_len = (*env)->GetArrayLength(env, auth_ctx_or_null);
        if (auth_len > 0) {
            auth_bytes = (*env)->GetByteArrayElements(env, auth_ctx_or_null, NULL);
            if (auth_bytes == NULL) {
                (*env)->ReleaseStringUTFChars(env, path, path_utf);
                return NULL;
            }
        }
    }

    ZdbBuffer out = {0};
    ZdbStatus status = normalize_status(zdb_get(
        h,
        path_utf,
        auth_bytes != NULL ? (const uint8_t*)auth_bytes : NULL,
        (size_t)auth_len,
        &out
    ));

    if (auth_bytes != NULL) {
        (*env)->ReleaseByteArrayElements(env, auth_ctx_or_null, auth_bytes, JNI_ABORT);
    }
    (*env)->ReleaseStringUTFChars(env, path, path_utf);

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

    const char* pat_utf = (*env)->GetStringUTFChars(env, pattern, NULL);
    if (pat_utf == NULL) {
        return (jint)ZDB_STATUS_INTERNAL_ERROR;
    }
    const char* rules_utf = (*env)->GetStringUTFChars(env, rules_json, NULL);
    if (rules_utf == NULL) {
        (*env)->ReleaseStringUTFChars(env, pattern, pat_utf);
        return (jint)ZDB_STATUS_INTERNAL_ERROR;
    }

    ZdbStatus status = normalize_status(zdb_register_policy(h, pat_utf, rules_utf));

    (*env)->ReleaseStringUTFChars(env, rules_json, rules_utf);
    (*env)->ReleaseStringUTFChars(env, pattern, pat_utf);
    return (jint)status;
}

JNIEXPORT jbyteArray JNICALL Java_dev_zdb_ZdbNative_nativePullChangesCursor(
    JNIEnv* env,
    jclass cls,
    jlong handle,
    jstring partition_id,
    jlong after_rev,
    jlong ordinal
) {
    (void)cls;
    ZdbHandle* h = handle_from_jlong(handle);
    if (h == NULL || partition_id == NULL || ordinal < 0 || ordinal > UINT32_MAX) {
        throw_zdb_exception(env, ZDB_STATUS_INVALID_ARGUMENT, "invalid handle, partitionId or ordinal");
        return NULL;
    }

    const char* pid_utf = (*env)->GetStringUTFChars(env, partition_id, NULL);
    if (pid_utf == NULL) {
        return NULL;
    }

    ZdbBuffer out = {0};
    ZdbStatus status = normalize_status(zdb_pull_changes_cursor(h, pid_utf, (uint64_t)after_rev, (uint32_t)ordinal, NULL, 0, &out));
    (*env)->ReleaseStringUTFChars(env, partition_id, pid_utf);

    return handle_wire_buffer_result(env, status, &out, "zdb_pull_changes failed");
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
    if (id_bytes == NULL) {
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
