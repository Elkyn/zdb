#ifndef ZDB_TEST_JNI_H
#define ZDB_TEST_JNI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef uint8_t jboolean;
typedef int8_t jbyte;
typedef uint16_t jchar;
typedef int16_t jshort;
typedef int32_t jint;
typedef int64_t jlong;
typedef float jfloat;
typedef double jdouble;
typedef jint jsize;

#define JNI_FALSE 0
#define JNI_TRUE 1
#define JNI_OK 0
#define JNI_ERR (-1)
#define JNI_COMMIT 1
#define JNI_ABORT 2

#define JNIEXPORT
#define JNICALL

typedef struct _jobject* jobject;
typedef jobject jclass;
typedef jobject jstring;
typedef jobject jarray;
typedef jarray jbyteArray;
typedef jobject jthrowable;
typedef struct _jmethodID* jmethodID;

struct JNINativeInterface_;
typedef const struct JNINativeInterface_* JNIEnv;

struct JNINativeInterface_ {
    jclass (*FindClass)(JNIEnv* env, const char* name);
    jmethodID (*GetMethodID)(JNIEnv* env, jclass clazz, const char* name, const char* sig);
    jobject (*NewObject)(JNIEnv* env, jclass clazz, jmethodID methodID, ...);
    jint (*Throw)(JNIEnv* env, jthrowable obj);
    jint (*ThrowNew)(JNIEnv* env, jclass clazz, const char* message);
    jboolean (*ExceptionCheck)(JNIEnv* env);
    void (*ExceptionClear)(JNIEnv* env);
    void (*DeleteLocalRef)(JNIEnv* env, jobject localRef);

    jstring (*NewStringUTF)(JNIEnv* env, const char* bytes);
    jsize (*GetStringLength)(JNIEnv* env, jstring string);
    const jchar* (*GetStringChars)(JNIEnv* env, jstring string, jboolean* isCopy);
    void (*ReleaseStringChars)(JNIEnv* env, jstring string, const jchar* chars);
    const char* (*GetStringUTFChars)(JNIEnv* env, jstring string, jboolean* isCopy);
    void (*ReleaseStringUTFChars)(JNIEnv* env, jstring string, const char* utf);

    jsize (*GetArrayLength)(JNIEnv* env, jarray array);
    jbyteArray (*NewByteArray)(JNIEnv* env, jsize length);
    jbyte* (*GetByteArrayElements)(JNIEnv* env, jbyteArray array, jboolean* isCopy);
    void (*ReleaseByteArrayElements)(JNIEnv* env, jbyteArray array, jbyte* elems, jint mode);
    void (*SetByteArrayRegion)(JNIEnv* env, jbyteArray array, jsize start, jsize len, const jbyte* buf);
    void (*GetByteArrayRegion)(JNIEnv* env, jbyteArray array, jsize start, jsize len, jbyte* buf);
};

#ifdef __cplusplus
}
#endif

#endif /* ZDB_TEST_JNI_H */
