#define _DARWIN_C_SOURCE 1
#define _XOPEN_SOURCE 700
#include <assert.h>
#include <ftw.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "jni.h"
#include "zdb.h"

/* Declarations for functions exported by zdb_jni.c */
JNIEXPORT jint JNICALL Java_dev_zdb_ZdbNative_nativeAbiVersion(JNIEnv* env, jclass cls);
JNIEXPORT jlong JNICALL Java_dev_zdb_ZdbNative_nativeOpen(JNIEnv* env, jclass cls, jstring data_dir, jstring config_json_or_null);
JNIEXPORT void JNICALL Java_dev_zdb_ZdbNative_nativeClose(JNIEnv* env, jclass cls, jlong handle);
JNIEXPORT jbyteArray JNICALL Java_dev_zdb_ZdbNative_nativeMutate(JNIEnv* env, jclass cls, jlong handle, jbyteArray wire_req);
JNIEXPORT jbyteArray JNICALL Java_dev_zdb_ZdbNative_nativeQuery(JNIEnv* env, jclass cls, jlong handle, jbyteArray wire_req);
JNIEXPORT jbyteArray JNICALL Java_dev_zdb_ZdbNative_nativeExplain(JNIEnv* env, jclass cls, jlong handle, jbyteArray wire_req);
JNIEXPORT jbyteArray JNICALL Java_dev_zdb_ZdbNative_nativeGet(JNIEnv* env, jclass cls, jlong handle, jstring path, jbyteArray auth_ctx_or_null);
JNIEXPORT jint JNICALL Java_dev_zdb_ZdbNative_nativeRegisterIndex(JNIEnv* env, jclass cls, jlong handle, jbyteArray def_wire_or_json);
JNIEXPORT jint JNICALL Java_dev_zdb_ZdbNative_nativeRegisterPolicy(JNIEnv* env, jclass cls, jlong handle, jstring pattern, jstring rules_json);
JNIEXPORT jbyteArray JNICALL Java_dev_zdb_ZdbNative_nativePullChangesChecked(
    JNIEnv*, jclass, jlong, jstring, jlong, jlong, jboolean, jlong, jbyteArray);
JNIEXPORT jbyteArray JNICALL Java_dev_zdb_ZdbNative_nativePullChanges(JNIEnv* env, jclass cls, jlong handle, jstring partition_id, jlong after_rev);
JNIEXPORT jstring JNICALL Java_dev_zdb_ZdbNative_nativeStatsJson(JNIEnv* env, jclass cls, jlong handle);
JNIEXPORT jint JNICALL Java_dev_zdb_ZdbNative_nativeValueCompare(JNIEnv* env, jclass cls, jbyteArray a_enc, jbyteArray b_enc);
JNIEXPORT jint JNICALL Java_dev_zdb_ZdbNative_nativeBucketFnv1a(JNIEnv* env, jclass cls, jbyteArray id_bytes, jint n);

/* --- Minimal Conforming JNI Stub Runtime --- */

typedef enum ObjKind {
    OBJ_CLASS = 1,
    OBJ_STRING = 2,
    OBJ_BYTE_ARRAY = 3,
    OBJ_EXCEPTION = 4
} ObjKind;

struct _jobject {
    ObjKind kind;
    char* str;
    uint8_t* bytes;
    jsize len;
    int32_t status_code;
};

struct _jmethodID {
    int id;
};

static struct _jmethodID g_ex_ctor = { 1 };
static jboolean g_has_exception = JNI_FALSE;
static int32_t g_last_ex_code = 0;
static char g_last_ex_msg[256] = {0};

#define ASSERT_NO_EXC(env) \
    do { \
        if ((*(env))->ExceptionCheck(env)) { \
            fprintf(stderr, "Unexpected JNI exception at %s:%d: code=%d msg=%s\n", \
                __FILE__, __LINE__, (int)g_last_ex_code, g_last_ex_msg); \
            assert(!(*(env))->ExceptionCheck(env)); \
        } \
    } while (0)

static struct _jobject* alloc_obj(ObjKind kind) {
    struct _jobject* o = (struct _jobject*)calloc(1, sizeof(struct _jobject));
    assert(o != NULL);
    o->kind = kind;
    return o;
}

static void free_obj(jobject obj) {
    if (obj == NULL) return;
    free(obj->str);
    free(obj->bytes);
    free(obj);
}

static jclass stub_FindClass(JNIEnv* env, const char* name) {
    (void)env;
    struct _jobject* cls = alloc_obj(OBJ_CLASS);
    cls->str = strdup(name);
    return cls;
}

static jmethodID stub_GetMethodID(JNIEnv* env, jclass clazz, const char* name, const char* sig) {
    (void)env;
    (void)clazz;
    if (strcmp(name, "<init>") == 0 && strcmp(sig, "(ILjava/lang/String;)V") == 0) {
        return &g_ex_ctor;
    }
    return NULL;
}

static jobject stub_NewObject(JNIEnv* env, jclass clazz, jmethodID methodID, ...) {
    (void)env;
    (void)clazz;
    struct _jobject* ex = alloc_obj(OBJ_EXCEPTION);
    if (methodID == &g_ex_ctor) {
        va_list ap;
        va_start(ap, methodID);
        jint code = va_arg(ap, jint);
        jstring jmsg = va_arg(ap, jstring);
        va_end(ap);
        ex->status_code = (int32_t)code;
        ex->str = strdup(jmsg != NULL && jmsg->str != NULL ? jmsg->str : "");
    }
    return ex;
}

static jint stub_Throw(JNIEnv* env, jthrowable obj) {
    (void)env;
    g_has_exception = JNI_TRUE;
    if (obj != NULL) {
        g_last_ex_code = obj->status_code;
        snprintf(g_last_ex_msg, sizeof(g_last_ex_msg), "%s", obj->str != NULL ? obj->str : "");
    }
    return JNI_OK;
}

static jint stub_ThrowNew(JNIEnv* env, jclass clazz, const char* message) {
    (void)env;
    (void)clazz;
    g_has_exception = JNI_TRUE;
    g_last_ex_code = -1;
    snprintf(g_last_ex_msg, sizeof(g_last_ex_msg), "%s", message != NULL ? message : "");
    return JNI_OK;
}

static jboolean stub_ExceptionCheck(JNIEnv* env) {
    (void)env;
    return g_has_exception;
}

static void stub_ExceptionClear(JNIEnv* env) {
    (void)env;
    g_has_exception = JNI_FALSE;
    g_last_ex_code = 0;
    g_last_ex_msg[0] = '\0';
}

static void stub_DeleteLocalRef(JNIEnv* env, jobject localRef) {
    (void)env;
    free_obj(localRef);
}

static jstring stub_NewStringUTF(JNIEnv* env, const char* bytes) {
    (void)env;
    struct _jobject* s = alloc_obj(OBJ_STRING);
    s->str = strdup(bytes != NULL ? bytes : "");
    return s;
}

/* The stub's string literals are ASCII. JVM tests exercise UTF-16. */
static jsize stub_GetStringLength(JNIEnv* env, jstring string) {
    (void)env;
    return (jsize)strlen(string->str);
}

static const jchar* stub_GetStringChars(JNIEnv* env, jstring string, jboolean* isCopy) {
    size_t length = (size_t)stub_GetStringLength(env, string);
    jchar* chars = calloc(length + 1, sizeof(*chars));
    assert(chars != NULL);
    if (isCopy) *isCopy = JNI_TRUE;
    for (size_t i = 0; i < length; ++i) chars[i] = (uint8_t)string->str[i];
    return chars;
}

static void stub_ReleaseStringChars(JNIEnv* env, jstring string, const jchar* chars) {
    (void)env;
    (void)string;
    free((void*)chars);
}

static const char* stub_GetStringUTFChars(JNIEnv* env, jstring string, jboolean* isCopy) {
    (void)env;
    if (isCopy != NULL) *isCopy = JNI_FALSE;
    return string != NULL ? string->str : NULL;
}

static void stub_ReleaseStringUTFChars(JNIEnv* env, jstring string, const char* utf) {
    (void)env;
    (void)string;
    (void)utf;
}

static jsize stub_GetArrayLength(JNIEnv* env, jarray array) {
    (void)env;
    return array != NULL ? array->len : 0;
}

static jbyteArray stub_NewByteArray(JNIEnv* env, jsize length) {
    (void)env;
    struct _jobject* arr = alloc_obj(OBJ_BYTE_ARRAY);
    arr->len = length;
    arr->bytes = length > 0 ? (uint8_t*)calloc((size_t)length, 1) : NULL;
    return arr;
}

static jbyte* stub_GetByteArrayElements(JNIEnv* env, jbyteArray array, jboolean* isCopy) {
    (void)env;
    if (isCopy != NULL) *isCopy = JNI_FALSE;
    return array != NULL ? (jbyte*)array->bytes : NULL;
}

static void stub_ReleaseByteArrayElements(JNIEnv* env, jbyteArray array, jbyte* elems, jint mode) {
    (void)env;
    (void)array;
    (void)elems;
    (void)mode;
}

static void stub_SetByteArrayRegion(JNIEnv* env, jbyteArray array, jsize start, jsize len, const jbyte* buf) {
    (void)env;
    if (array != NULL && array->bytes != NULL && buf != NULL && len > 0) {
        memcpy(array->bytes + start, buf, (size_t)len);
    }
}

static void stub_GetByteArrayRegion(JNIEnv* env, jbyteArray array, jsize start, jsize len, jbyte* buf) {
    (void)env;
    if (array != NULL && array->bytes != NULL && buf != NULL && len > 0) {
        memcpy(buf, array->bytes + start, (size_t)len);
    }
}

static const struct JNINativeInterface_ g_jni_iface = {
    .FindClass = stub_FindClass,
    .GetMethodID = stub_GetMethodID,
    .NewObject = stub_NewObject,
    .Throw = stub_Throw,
    .ThrowNew = stub_ThrowNew,
    .ExceptionCheck = stub_ExceptionCheck,
    .ExceptionClear = stub_ExceptionClear,
    .DeleteLocalRef = stub_DeleteLocalRef,
    .NewStringUTF = stub_NewStringUTF,
    .GetStringLength = stub_GetStringLength,
    .GetStringChars = stub_GetStringChars,
    .ReleaseStringChars = stub_ReleaseStringChars,
    .GetStringUTFChars = stub_GetStringUTFChars,
    .ReleaseStringUTFChars = stub_ReleaseStringUTFChars,
    .GetArrayLength = stub_GetArrayLength,
    .NewByteArray = stub_NewByteArray,
    .GetByteArrayElements = stub_GetByteArrayElements,
    .ReleaseByteArrayElements = stub_ReleaseByteArrayElements,
    .SetByteArrayRegion = stub_SetByteArrayRegion,
    .GetByteArrayRegion = stub_GetByteArrayRegion,
};

/* --- Wire Buffer Helpers for Test --- */

typedef struct Buf {
    uint8_t* data;
    size_t len;
    size_t cap;
} Buf;

static void buf_ensure(Buf* b, size_t extra) {
    if (b->len + extra <= b->cap) return;
    size_t next = b->cap == 0 ? 256 : b->cap * 2;
    while (next < b->len + extra) next *= 2;
    b->data = (uint8_t*)realloc(b->data, next);
    assert(b->data != NULL);
    b->cap = next;
}

static void w_u8(Buf* b, uint8_t v) {
    buf_ensure(b, 1);
    b->data[b->len++] = v;
}

static void w_u16(Buf* b, uint16_t v) {
    buf_ensure(b, 2);
    b->data[b->len++] = (uint8_t)(v & 0xff);
    b->data[b->len++] = (uint8_t)((v >> 8) & 0xff);
}

static void w_u32(Buf* b, uint32_t v) {
    buf_ensure(b, 4);
    b->data[b->len++] = (uint8_t)(v & 0xff);
    b->data[b->len++] = (uint8_t)((v >> 8) & 0xff);
    b->data[b->len++] = (uint8_t)((v >> 16) & 0xff);
    b->data[b->len++] = (uint8_t)((v >> 24) & 0xff);
}

static void w_u64(Buf* b, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        w_u8(b, (uint8_t)((v >> (i * 8)) & 0xff));
    }
}

static void w_str(Buf* b, const char* s) {
    uint32_t n = (uint32_t)strlen(s);
    w_u32(b, n);
    buf_ensure(b, n);
    memcpy(b->data + b->len, s, n);
    b->len += n;
}

static Buf wrap_frame(uint8_t msg_type, uint32_t req_id, const Buf* payload) {
    Buf f = {0};
    w_u16(&f, 0x5A44);
    w_u8(&f, 1);
    w_u8(&f, msg_type);
    w_u16(&f, 0);
    w_u16(&f, 0);
    w_u32(&f, req_id);
    w_u32(&f, (uint32_t)payload->len);
    buf_ensure(&f, payload->len);
    if (payload->len > 0) {
        memcpy(f.data + f.len, payload->data, payload->len);
        f.len += payload->len;
    }
    return f;
}

static uint16_t r_u16(const uint8_t* p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t r_u32(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t r_u64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= ((uint64_t)p[i]) << (i * 8);
    return v;
}

static jbyteArray make_jbytes(JNIEnv* env, const uint8_t* data, size_t len) {
    jbyteArray arr = (*env)->NewByteArray(env, (jsize)len);
    if (len > 0) (*env)->SetByteArrayRegion(env, arr, 0, (jsize)len, (const jbyte*)data);
    return arr;
}

static Buf build_set_post_req(uint32_t req_id, const char* mut_id, const char* path, const char* author_id, int64_t likes) {
    Buf p = {0};
    w_str(&p, "c-jni-test");
    w_str(&p, mut_id);
    w_u64(&p, 0);
    w_u8(&p, 0); /* no recordGeneration */
    w_u8(&p, 0); /* SET */
    w_str(&p, path);
    /* ObjectVal: sorted keys "authorId", "likes" */
    w_u8(&p, 10);
    w_u32(&p, 2);
    w_str(&p, "authorId");
    w_u8(&p, 6);
    w_str(&p, author_id);
    w_str(&p, "likes");
    w_u8(&p, 3);
    w_u64(&p, (uint64_t)likes);
    w_u64(&p, 0);
    w_u64(&p, 0);
    Buf f = wrap_frame(5 /* MUTATE_REQ */, req_id, &p);
    free(p.data);
    return f;
}

static Buf build_likes_query_req(uint32_t req_id, uint8_t msg_type, const char* path) {
    Buf p = {0};
    w_str(&p, path);
    w_u8(&p, 0x08); /* has_limit */
    w_u32(&p, 1); /* 1 filter: likes >= 20 */
    w_str(&p, "likes");
    w_u8(&p, 5); /* GE */
    w_u8(&p, 3); /* int64 */
    w_u64(&p, 20);
    w_u32(&p, 1); /* 1 order_by: likes desc */
    w_str(&p, "likes");
    w_u8(&p, 1); /* desc */
    w_u32(&p, 10); /* limit */
    w_u32(&p, 0); /* projections */
    w_u32(&p, 0); /* include_refs */
    Buf f = wrap_frame(msg_type, req_id, &p);
    free(p.data);
    return f;
}

static int remove_test_entry(const char *path, const struct stat *stat_info, int type, struct FTW *state) {
    (void)stat_info;
    (void)type;
    (void)state;
    return remove(path);
}

int main(void) {
    JNIEnv env_val = &g_jni_iface;
    JNIEnv* env = &env_val;

    char tmpl[] = "./hemefox-jni-XXXXXX";
    char* dir = mkdtemp(tmpl);
    assert(dir != NULL);

    /* 1. nativeAbiVersion */
    jint ver = Java_dev_zdb_ZdbNative_nativeAbiVersion(env, NULL);
    ASSERT_NO_EXC(env);
    assert(ver >= 1);

    /* 2. nativeBucketFnv1a */
    jbyteArray foobar = make_jbytes(env, (const uint8_t*)"foobar", 6);
    assert(Java_dev_zdb_ZdbNative_nativeBucketFnv1a(env, NULL, foobar, -1) == 0);
    jint bkt = Java_dev_zdb_ZdbNative_nativeBucketFnv1a(env, NULL, foobar, 16);
    ASSERT_NO_EXC(env);
    assert(bkt == (jint)zdb_bucket_fnv1a("foobar", 6, 16));
    free_obj(foobar);

    /* 3. nativeValueCompare: int64(5) == float64(5.0) and int64(1) < string("a") */
    uint8_t enc_i5[9] = { 3, 5, 0, 0, 0, 0, 0, 0, 0 };
    Buf f5 = {0};
    w_u8(&f5, 4);
    double d5 = 5.0;
    uint64_t d5_bits = 0;
    memcpy(&d5_bits, &d5, 8);
    w_u64(&f5, d5_bits);
    Buf sa = {0};
    w_u8(&sa, 6);
    w_str(&sa, "a");

    jbyteArray ja = make_jbytes(env, enc_i5, sizeof(enc_i5));
    jbyteArray jb = make_jbytes(env, f5.data, f5.len);
    jbyteArray jc = make_jbytes(env, sa.data, sa.len);
    assert(Java_dev_zdb_ZdbNative_nativeValueCompare(env, NULL, ja, jb) == 0);
    ASSERT_NO_EXC(env);
    assert(Java_dev_zdb_ZdbNative_nativeValueCompare(env, NULL, ja, jc) == -1);
    ASSERT_NO_EXC(env);
    assert(Java_dev_zdb_ZdbNative_nativeValueCompare(env, NULL, jc, ja) == 1);
    ASSERT_NO_EXC(env);
    free_obj(ja);
    free_obj(jb);
    free_obj(jc);
    free(f5.data);
    free(sa.data);

    /* 4. nativeOpen */
    jstring jdir = (*env)->NewStringUTF(env, dir);
    jlong handle = Java_dev_zdb_ZdbNative_nativeOpen(env, NULL, jdir, NULL);
    ASSERT_NO_EXC(env);
    assert(handle != 0);
    free_obj(jdir);

    /* 5. nativeRegisterIndex */
    const char* idx_json =
        "{\"id\":1,\"name\":\"likes_desc\",\"collection_pattern\":\"/orgs/$orgId/posts/$postId\","
        "\"kind\":\"scalar\",\"state\":\"ready\",\"fields\":[{\"name\":\"likes\",\"direction\":\"desc\"}]}";
    jbyteArray jidx = make_jbytes(env, (const uint8_t*)idx_json, strlen(idx_json));
    jint idx_status = Java_dev_zdb_ZdbNative_nativeRegisterIndex(env, NULL, handle, jidx);
    ASSERT_NO_EXC(env);
    assert(idx_status == ZDB_STATUS_OK);
    free_obj(jidx);

    /* 6. nativeRegisterPolicy */
    jstring jpat = (*env)->NewStringUTF(env, "/orgs/$orgId/posts/$postId");
    jstring jrules = (*env)->NewStringUTF(env, "{\"can_get\":\"record.authorId == auth.uid\"}");
    jint pol_status = Java_dev_zdb_ZdbNative_nativeRegisterPolicy(env, NULL, handle, jpat, jrules);
    ASSERT_NO_EXC(env);
    assert(pol_status == ZDB_STATUS_OK);
    free_obj(jpat);
    free_obj(jrules);

    /* 7. nativeMutate (2 records) */
    Buf m1 = build_set_post_req(1, "mut-1", "/orgs/acme/posts/p1", "alice", 10);
    jbyteArray jm1 = make_jbytes(env, m1.data, m1.len);
    jbyteArray rm1 = Java_dev_zdb_ZdbNative_nativeMutate(env, NULL, handle, jm1);
    ASSERT_NO_EXC(env);
    assert(rm1 != NULL && rm1->len >= 16);
    assert(r_u16(rm1->bytes) == 0x5A44 && rm1->bytes[3] == 6 /* MUTATE_RESP */);
    free_obj(jm1);
    free_obj(rm1);
    free(m1.data);

    Buf m2 = build_set_post_req(2, "mut-2", "/orgs/acme/posts/p2", "bob", 50);
    jbyteArray jm2 = make_jbytes(env, m2.data, m2.len);
    jbyteArray rm2 = Java_dev_zdb_ZdbNative_nativeMutate(env, NULL, handle, jm2);
    ASSERT_NO_EXC(env);
    assert(rm2 != NULL && rm2->len >= 16);
    assert(r_u16(rm2->bytes) == 0x5A44 && rm2->bytes[3] == 6 /* MUTATE_RESP */);
    free_obj(jm2);
    free_obj(rm2);
    free(m2.data);

    /* 8. nativeGet with RLS allowed and RLS denied */
    const char* auth_alice = "{\"uid\":\"alice\",\"authenticated\":true}";
    jbyteArray jauth = make_jbytes(env, (const uint8_t*)auth_alice, strlen(auth_alice));
    jstring jp1 = (*env)->NewStringUTF(env, "/orgs/acme/posts/p1");
    jbyteArray gp1 = Java_dev_zdb_ZdbNative_nativeGet(env, NULL, handle, jp1, jauth);
    ASSERT_NO_EXC(env);
    assert(gp1 != NULL && gp1->len > 0 && gp1->bytes[0] == 10 /* OBJECT */);
    free_obj(jp1);
    free_obj(gp1);

    jstring jp2 = (*env)->NewStringUTF(env, "/orgs/acme/posts/p2");
    jbyteArray gp2 = Java_dev_zdb_ZdbNative_nativeGet(env, NULL, handle, jp2, jauth);
    /* RLS-denied point-get returns ABSENT identically to missing record (zero existence oracle) */
    ASSERT_NO_EXC(env);
    assert(gp2 != NULL && gp2->len == 1 && gp2->bytes[0] == 0 /* ABSENT */);
    free_obj(gp2);
    free_obj(jp2);
    free_obj(jauth);

    /* 9. nativeQuery (likes >= 20 -> returns p2 only, count = 1) */
    Buf q = build_likes_query_req(3, 3 /* QUERY_REQ */, "/orgs/acme/posts");
    jbyteArray jq = make_jbytes(env, q.data, q.len);
    jbyteArray rq = Java_dev_zdb_ZdbNative_nativeQuery(env, NULL, handle, jq);
    ASSERT_NO_EXC(env);
    assert(rq != NULL && rq->len >= 16 + 28);
    assert(rq->bytes[3] == 4 /* QUERY_RESP */);
    uint64_t q_count = r_u64(rq->bytes + 16 + 16);
    uint32_t q_items = r_u32(rq->bytes + 16 + 24);
    assert(q_count == 1 && q_items == 1);
    free_obj(jq);
    free_obj(rq);
    free(q.data);

    /* 10. nativeExplain (verifies indexId == 1) */
    Buf ex = build_likes_query_req(4, 16 /* EXPLAIN_REQ */, "/orgs/acme/posts");
    jbyteArray jex = make_jbytes(env, ex.data, ex.len);
    jbyteArray rex = Java_dev_zdb_ZdbNative_nativeExplain(env, NULL, handle, jex);
    ASSERT_NO_EXC(env);
    assert(rex != NULL && rex->len >= 16 + 6);
    assert(rex->bytes[3] == 17 /* EXPLAIN_RESP */);
    assert(rex->bytes[16 + 1] == 1 /* has_index */);
    assert(r_u32(rex->bytes + 16 + 2) == 1 /* indexId == 1 */);
    free_obj(jex);
    free_obj(rex);
    free(ex.data);

    /* 11. nativePullChanges (auto-boundary routes /orgs/acme/posts/... -> partition "orgs") */
    jstring jpid = (*env)->NewStringUTF(env, "orgs");
    jbyteArray rpull = Java_dev_zdb_ZdbNative_nativePullChanges(env, NULL, handle, jpid, 0);
    ASSERT_NO_EXC(env);
    assert(rpull != NULL && rpull->len >= 16 + 36);
    assert(rpull->bytes[3] == 15 /* SYNC_PULL_RESP */);
    uint32_t ev_count = r_u32(rpull->bytes + 16 + 32);
    assert(ev_count == 2);
    const jlong invalid[][3] = {
        { -2, 0, 1 }, { 0, -1, 1 }, { 0, (jlong)UINT32_MAX + 1, 1 }, { 0, 0, -1 }
    };
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        assert(Java_dev_zdb_ZdbNative_nativePullChangesChecked(
            env, NULL, handle, jpid, invalid[i][0], invalid[i][1], JNI_TRUE, invalid[i][2], NULL) == NULL);
        assert((*env)->ExceptionCheck(env) && g_last_ex_code == ZDB_STATUS_INVALID_ARGUMENT);
        (*env)->ExceptionClear(env);
    }
    free_obj(jpid);
    free_obj(rpull);

    /* 12. nativeStatsJson */
    jstring jstats = Java_dev_zdb_ZdbNative_nativeStatsJson(env, NULL, handle);
    ASSERT_NO_EXC(env);
    assert(jstats != NULL && strstr(jstats->str, "\"database_epoch\"") != NULL);
    free_obj(jstats);

    /* 13. nativeClose */
    Java_dev_zdb_ZdbNative_nativeClose(env, NULL, handle);
    ASSERT_NO_EXC(env);

    /* 14. Fail-closed auth enforcement when jwt_hs256_secret is configured and allow_anonymous is false */
    jstring jdir2 = (*env)->NewStringUTF(env, dir);
    jstring short_key = (*env)->NewStringUTF(env, "{\"jwt_hs256_secret\":\"too-short\"}");
    assert(Java_dev_zdb_ZdbNative_nativeOpen(env, NULL, jdir2, short_key) == 0);
    assert((*env)->ExceptionCheck(env) && g_last_ex_code == ZDB_STATUS_INVALID_ARGUMENT);
    (*env)->ExceptionClear(env);
    free_obj(short_key);
    jstring jsec_cfg = (*env)->NewStringUTF(
        env,
        "{\"allow_anonymous\":false,\"jwt_hs256_secret\":\"jni-test-only-placeholder-32-bytes-long\"}"
    );
    jlong sec_handle = Java_dev_zdb_ZdbNative_nativeOpen(env, NULL, jdir2, jsec_cfg);
    ASSERT_NO_EXC(env);
    assert(sec_handle != 0);
    free_obj(jdir2);
    free_obj(jsec_cfg);

    jstring jsec_p1 = (*env)->NewStringUTF(env, "/orgs/acme/posts/p1");
    jbyteArray jforged = make_jbytes(env, (const uint8_t*)auth_alice, strlen(auth_alice));
    jbyteArray g_forged = Java_dev_zdb_ZdbNative_nativeGet(env, NULL, sec_handle, jsec_p1, jforged);
    assert(g_forged == NULL);
    assert((*env)->ExceptionCheck(env));
    assert(g_last_ex_code == ZDB_STATUS_PERMISSION_DENIED);
    (*env)->ExceptionClear(env);
    free_obj(jforged);

    jbyteArray g_anon = Java_dev_zdb_ZdbNative_nativeGet(env, NULL, sec_handle, jsec_p1, NULL);
    assert(g_anon == NULL);
    assert((*env)->ExceptionCheck(env));
    assert(g_last_ex_code == ZDB_STATUS_PERMISSION_DENIED);
    (*env)->ExceptionClear(env);
    free_obj(jsec_p1);

    Java_dev_zdb_ZdbNative_nativeClose(env, NULL, sec_handle);
    ASSERT_NO_EXC(env);

    assert(nftw(dir, remove_test_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);
    printf("14 Hemefox JNI checks passed\n");
    return 0;
}
