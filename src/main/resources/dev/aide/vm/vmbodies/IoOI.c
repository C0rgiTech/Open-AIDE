
// ==================== Aide Stack VM ====================
#define VM_STATE_OK         0
#define VM_STATE_EXCEPTION  1

#define VM_RK_VOID    0
#define VM_RK_INT     1
#define VM_RK_LONG    2
#define VM_RK_FLOAT   3
#define VM_RK_DOUBLE  4
#define VM_RK_OBJECT  5

#define VM_OP_IFLT 0x63
#define VM_OP_CM_REM_I32_AB 0xBF
#define VM_OP_IASTORE 0x7B
#define VM_OP_CM_SHR_I32_AB 0xC1
#define VM_OP_ISHR 0x19
#define VM_OP_CM_INC_I64_B 0xC9
#define VM_OP_LAND 0x25
#define VM_OP_SALOAD 0x7A
#define VM_OP_CM_NOR_I32_AB 0xB9
#define VM_OP_NOP 0x00
#define VM_OP_NOP_EXT 0x0A
#define VM_OP_CM_SHL_I64_AB 0xD3
#define VM_OP_CM_MUL_I32_AB 0xBD
#define VM_OP_INEG 0x1B
#define VM_OP_IFNULL 0x6F
#define VM_OP_I2L 0x50
#define VM_OP_FCMPL 0x41
#define VM_OP_I2S 0x5E
#define VM_OP_SASTORE 0x8D
#define VM_OP_CM_SHR_I64_AB 0xD4
#define VM_OP_IF_ICMPGT 0x6B
#define VM_OP_CM_MUL_I64_AB 0xD0
#define VM_OP_DMUL 0x3A
#define VM_OP_IFLE 0x66
#define VM_OP_FRETURN 0x93
#define VM_OP_IREM 0x14
#define VM_OP_ISUB 0x11
#define VM_OP_PUTFIELD 0x9F
#define VM_OP_GOTO 0x60
#define VM_OP_F2D 0x58
#define VM_OP_I2D 0x52
#define VM_OP_DADD 0x38
#define VM_OP_IMUL 0x12
#define VM_OP_DUP_X1 0x0D
#define VM_OP_LDC_STRING 0xA4
#define VM_OP_LUSHR 0x2A
#define VM_OP_CM_NOT_I32_A 0xB3
#define VM_OP_INSTANCEOF 0x9D
#define VM_OP_SWAP 0x5F
#define VM_OP_DUP 0x0C
#define VM_OP_PUTSTATIC_I 0x82
#define VM_OP_PUTSTATIC_L 0x84
#define VM_OP_CONST_NULL 0x05
#define VM_OP_IF_ICMPEQ 0x67
#define VM_OP_LMUL 0x22
#define VM_OP_DUP2_X1 0x3E
#define VM_OP_FSUB 0x31
#define VM_OP_INVOKEVIRTUAL 0xA0
#define VM_OP_LASTORE 0x7C
#define VM_OP_LREM 0x24
#define VM_OP_IF_ICMPLE 0x6C
#define VM_OP_DUP2 0x0F
#define VM_OP_INVOKESTATIC 0xA2
#define VM_OP_KEY_MIX 0x0B
#define VM_OP_CM_USHR_I64_AB 0xD5
#define VM_OP_CM_REM_I64_AB 0xD2
#define VM_OP_LDC_CLASS 0xA5
#define VM_OP_GETSTATIC_A 0x89
#define VM_OP_IRETURN 0x91
#define VM_OP_STORE_LOCAL 0x08
#define VM_OP_IF_ACMPEQ 0x6D
#define VM_OP_DREM 0x3C
#define VM_OP_CONST_I32 0x01
#define VM_OP_LSUB 0x21
#define VM_OP_AASTORE 0x7F
#define VM_OP_I2C 0x5D
#define VM_OP_L2F 0x54
#define VM_OP_PUTSTATIC_A 0x8A
#define VM_OP_CM_POP_I64_B 0xC4
#define VM_OP_GETFIELD 0x9E
#define VM_OP_CALL_NATIVE 0x80
#define VM_OP_GETSTATIC_I 0x81
#define VM_OP_BALOAD 0x78
#define VM_OP_ARETURN 0x95
#define VM_OP_IF_ICMPLT 0x69
#define VM_OP_F2L 0x57
#define VM_OP_IF_ACMPNE 0x6E
#define VM_OP_CM_NAND_I64_AB_T 0xCD
#define VM_OP_FREM 0x34
#define VM_OP_DUP_X2 0x0E
#define VM_OP_ANEWARRAY 0x9B
#define VM_OP_DASTORE 0x7E
#define VM_OP_FADD 0x30
#define VM_OP_CM_DIV_I32_AB 0xBE
#define VM_OP_F2I 0x56
#define VM_OP_INVOKEINTERFACE 0xA3
#define VM_OP_DRETURN 0x94
#define VM_OP_LOAD_LOCAL 0x06
#define VM_OP_CM_POP_I32_B 0xB1
#define VM_OP_DALOAD 0x76
#define VM_OP_GETSTATIC_L 0x83
#define VM_OP_FMUL 0x32
#define VM_OP_LOR 0x26
#define VM_OP_CM_POP_I64_A 0xC3
#define VM_OP_CM_INC_I32_B 0xB6
#define VM_OP_CM_NOT_I64_A 0xC6
#define VM_OP_CASTORE 0x8C
#define VM_OP_IADD 0x10
#define VM_OP_LALOAD 0x74
#define VM_OP_NEW 0x9A
#define VM_OP_CM_NAND_I64_AB 0xCB
#define VM_OP_I2B 0x5C
#define VM_OP_PUTSTATIC_F 0x86
#define VM_OP_CM_POP_I32_A 0xB0
#define VM_OP_CM_NAND_I32_AB 0xB8
#define VM_OP_LOOKUPSWITCH 0x72
#define VM_OP_CM_ADD_I32_AB 0xB7
#define VM_OP_CM_NOT_I64_B 0xC7
#define VM_OP_IDIV 0x13
#define VM_OP_CM_NAND_I64_AT_A 0xCE
#define VM_OP_IF_ICMPGE 0x6A
#define VM_OP_L2I 0x53
#define VM_OP_LDIV 0x23
#define VM_OP_LSHL 0x28
#define VM_OP_CM_NOR_I64_AB 0xCC
#define VM_OP_FNEG 0x35
#define VM_OP_IFNE 0x62
#define VM_OP_IALOAD 0x73
#define VM_OP_GETSTATIC_F 0x85
#define VM_OP_CALOAD 0x79
#define VM_OP_MONITORENTER 0x98
#define VM_OP_CM_NAND_I32_AT_A 0xBB
#define VM_OP_LSHR 0x29
#define VM_OP_DCMPL 0x43
#define VM_OP_CONST_I64 0x02
#define VM_OP_MULTIANEWARRAY 0xA6
#define VM_OP_LRETURN 0x92
#define VM_OP_LXOR 0x27
#define VM_OP_FCMPG 0x42
#define VM_OP_ATHROW 0x96
#define VM_OP_IFGE 0x64
#define VM_OP_CM_PUSH_I32_A 0xB2
#define VM_OP_IFNONNULL 0x70
#define VM_OP_CM_PUSH_I64_A 0xC5
#define VM_OP_D2L 0x5A
#define VM_OP_CM_SHL_I32_AB 0xC0
#define VM_OP_FALOAD 0x75
#define VM_OP_EXCEPTION_ENTER 0x97
#define VM_OP_CM_NAND_I32_AB_T 0xBA
#define VM_OP_IF_ICMPNE 0x68
#define VM_OP_TABLESWITCH 0x71
#define VM_OP_CM_DIV_I64_AB 0xD1
#define VM_OP_FASTORE 0x7D
#define VM_OP_LADD 0x20
#define VM_OP_I2F 0x51
#define VM_OP_CM_NAND_I32_BT_B 0xBC
#define VM_OP_IAND 0x15
#define VM_OP_CONST_F64 0x04
#define VM_OP_CM_NAND_I64_BT_B 0xCF
#define VM_OP_CONST_F32 0x03
#define VM_OP_AALOAD 0x77
#define VM_OP_POP_N 0x09
#define VM_OP_DSUB 0x39
#define VM_OP_MONITOREXIT 0x99
#define VM_OP_ARRAYLENGTH 0x8E
#define VM_OP_LNEG 0x2B
#define VM_OP_DNEG 0x3D
#define VM_OP_DUP2_X2 0x3F
#define VM_OP_L2D 0x55
#define VM_OP_IFEQ 0x61
#define VM_OP_D2I 0x59
#define VM_OP_NEWARRAY 0x8F
#define VM_OP_IOR 0x16
#define VM_OP_INVOKESPECIAL 0xA1
#define VM_OP_GETSTATIC_D 0x87
#define VM_OP_CHECKCAST 0x9C
#define VM_OP_BASTORE 0x8B
#define VM_OP_ISHL 0x18
#define VM_OP_CM_NOT_I32_B 0xB4
#define VM_OP_CM_INC_I64_A 0xC8
#define VM_OP_DDIV 0x3B
#define VM_OP_CM_USHR_I32_AB 0xC2
#define VM_OP_IFGT 0x65
#define VM_OP_IXOR 0x17
#define VM_OP_D2F 0x5B
#define VM_OP_PUTSTATIC_D 0x88
#define VM_OP_IINC 0x07
#define VM_OP_RETURN 0x90
#define VM_OP_FDIV 0x33
#define VM_OP_IUSHR 0x1A
#define VM_OP_CM_ADD_I64_AB 0xCA
#define VM_OP_DCMPG 0x44
#define VM_OP_CM_INC_I32_A 0xB5
#define VM_OP_LCMP 0x40

            typedef void (*vmp_bridge_fn)(JNIEnv*, jobject, StackValue*, StackValue*, int*, int, int, int*);
typedef struct { const char *owner; const char *name; const char *desc; jclass cls; jfieldID fid; } vmp_static_field_ref;
typedef struct { const char *owner; const char *name; const char *desc; int opcode; jclass cls; jmethodID mid; } vmp_method_ref;
typedef struct { uint16_t start_pc; uint16_t end_pc; uint16_t handler_pc; uint16_t catch_type_idx; } vmp_ex_entry;

            uint32_t aide_vm_last_pc = 0;
            uint32_t aide_vm_last_op = 0;
            uint32_t aide_vm_last_sp = 0;
            uint32_t aide_vm_last_reason = 0;
            uint32_t aide_vm_last_mid = 0;
            uint32_t aide_vm_last_argc = 0;

            static inline uint16_t vm_read_u16(const uint8_t *p) {
                return ((uint16_t)p[0] << 8) | (uint16_t)p[1];
            }

            static inline int16_t vm_read_i16(const uint8_t *p) {
                return (int16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
            }

            static inline int32_t vm_read_i32(const uint8_t *p) {
                return (int32_t)(((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
                               | ((uint32_t)p[2] << 8)  | (uint32_t)p[3]);
            }

            static inline int64_t vm_read_i64(const uint8_t *p) {
                return (int64_t)(((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48)
                               | ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32)
                               | ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16)
                               | ((uint64_t)p[6] << 8)  | (uint64_t)p[7]);
            }

            static inline float vm_read_f32(const uint8_t *p) {
                uint32_t u = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
                           | ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
                float f;
                memcpy(&f, &u, 4);
                return f;
            }

            static inline double vm_read_f64(const uint8_t *p) {
                uint64_t u = ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48)
                           | ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32)
                           | ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16)
                           | ((uint64_t)p[6] << 8)  | (uint64_t)p[7];
                double d;
                memcpy(&d, &u, 8);
                return d;
            }

            static void vm_throw_arith(JNIEnv* env, const char* msg) {
                throw_arith(env, msg);
            }

            static void aide_vm_shadow_init(aide_vm_shadow_array *slot) {
                memset(slot, 0, sizeof(*slot));
                slot->dirty_lo = 0x7fffffff;
                slot->dirty_hi = 0;
            }

            static void aide_vm_shadow_release(JNIEnv *env, aide_vm_shadow_array *slot) {
                if (slot == NULL) return;
                if (slot->ref != NULL && slot->data != NULL && slot->dirty) {
                    jint lo = slot->dirty_lo < 0 ? 0 : slot->dirty_lo;
                    jint hi = slot->dirty_hi > slot->length ? slot->length : slot->dirty_hi;
                    if (hi > lo) {
                        void *ptr = (uint8_t*)slot->data + ((size_t)lo * (size_t)slot->elem_size);
                        switch (slot->type_tag) {
                            case 'Z': (*env)->SetBooleanArrayRegion(env, (jbooleanArray)slot->ref, lo, hi - lo, (const jboolean*)ptr); break;
                            case 'B': (*env)->SetByteArrayRegion(env, (jbyteArray)slot->ref, lo, hi - lo, (const jbyte*)ptr); break;
                            case 'C': (*env)->SetCharArrayRegion(env, (jcharArray)slot->ref, lo, hi - lo, (const jchar*)ptr); break;
                            case 'S': (*env)->SetShortArrayRegion(env, (jshortArray)slot->ref, lo, hi - lo, (const jshort*)ptr); break;
                            case 'I': (*env)->SetIntArrayRegion(env, (jintArray)slot->ref, lo, hi - lo, (const jint*)ptr); break;
                            case 'J': (*env)->SetLongArrayRegion(env, (jlongArray)slot->ref, lo, hi - lo, (const jlong*)ptr); break;
                            case 'F': (*env)->SetFloatArrayRegion(env, (jfloatArray)slot->ref, lo, hi - lo, (const jfloat*)ptr); break;
                            case 'D': (*env)->SetDoubleArrayRegion(env, (jdoubleArray)slot->ref, lo, hi - lo, (const jdouble*)ptr); break;
                        }
                    }
                }
                if (slot->data != NULL) {
                    memset(slot->data, 0, (size_t)slot->length * (size_t)slot->elem_size);
                    free(slot->data);
                }
                if (slot->ref != NULL) (*env)->DeleteLocalRef(env, slot->ref);
                aide_vm_shadow_init(slot);
            }

            static void aide_vm_shadow_sync_all(JNIEnv *env, aide_vm_shadow_array *slots, int count) {
                if (slots == NULL) return;
                for (int i = 0; i < count; i++) {
                    if (slots[i].ref != NULL) aide_vm_shadow_release(env, &slots[i]);
                    if ((*env)->ExceptionCheck(env)) return;
                }
            }

            static void aide_vm_shadow_sync_preserve_exception(JNIEnv *env, aide_vm_shadow_array *slots, int count) {
                jthrowable pending = (*env)->ExceptionOccurred(env);
                if (pending != NULL) {
                    (*env)->ExceptionClear(env);
                }
                aide_vm_shadow_sync_all(env, slots, count);
                if (pending != NULL) {
                    if ((*env)->ExceptionCheck(env)) {
                        (*env)->ExceptionClear(env);
                    }
                    (*env)->Throw(env, pending);
                    (*env)->DeleteLocalRef(env, pending);
                }
            }

            static size_t aide_vm_shadow_elem_size(uint8_t type_tag) {
                switch (type_tag) {
                    case 'Z': return sizeof(jboolean);
                    case 'B': return sizeof(jbyte);
                    case 'C': return sizeof(jchar);
                    case 'S': return sizeof(jshort);
                    case 'I': return sizeof(jint);
                    case 'J': return sizeof(jlong);
                    case 'F': return sizeof(jfloat);
                    case 'D': return sizeof(jdouble);
                    default: return 0;
                }
            }

            static int aide_vm_shadow_copy_in(JNIEnv *env, aide_vm_shadow_array *slot, jarray arr, uint8_t type_tag) {
                size_t elem = aide_vm_shadow_elem_size(type_tag);
                if (elem == 0 || arr == NULL) return VM_STATE_EXCEPTION;
                jint len = (*env)->GetArrayLength(env, arr);
                if ((*env)->ExceptionCheck(env)) return VM_STATE_EXCEPTION;
                size_t bytes = (size_t)len * elem;
                void *buf = bytes == 0 ? calloc(1, 1) : malloc(bytes);
                if (buf == NULL) {
                    jclass oom = (*env)->FindClass(env, "java/lang/OutOfMemoryError");
                    if (oom != NULL) (*env)->ThrowNew(env, oom, "shadow array allocation failed");
                    if (oom != NULL) (*env)->DeleteLocalRef(env, oom);
                    return VM_STATE_EXCEPTION;
                }
                if (len > 0) {
                    switch (type_tag) {
                        case 'Z': (*env)->GetBooleanArrayRegion(env, (jbooleanArray)arr, 0, len, (jboolean*)buf); break;
                        case 'B': (*env)->GetByteArrayRegion(env, (jbyteArray)arr, 0, len, (jbyte*)buf); break;
                        case 'C': (*env)->GetCharArrayRegion(env, (jcharArray)arr, 0, len, (jchar*)buf); break;
                        case 'S': (*env)->GetShortArrayRegion(env, (jshortArray)arr, 0, len, (jshort*)buf); break;
                        case 'I': (*env)->GetIntArrayRegion(env, (jintArray)arr, 0, len, (jint*)buf); break;
                        case 'J': (*env)->GetLongArrayRegion(env, (jlongArray)arr, 0, len, (jlong*)buf); break;
                        case 'F': (*env)->GetFloatArrayRegion(env, (jfloatArray)arr, 0, len, (jfloat*)buf); break;
                        case 'D': (*env)->GetDoubleArrayRegion(env, (jdoubleArray)arr, 0, len, (jdouble*)buf); break;
                    }
                    if ((*env)->ExceptionCheck(env)) {
                        memset(buf, 0, bytes);
                        free(buf);
                        return VM_STATE_EXCEPTION;
                    }
                }
                slot->ref = (jarray)(*env)->NewLocalRef(env, arr);
                if (slot->ref == NULL && arr != NULL) {
                    memset(buf, 0, bytes);
                    free(buf);
                    return VM_STATE_EXCEPTION;
                }
                slot->data = buf;
                slot->length = len;
                slot->elem_size = (jint)elem;
                slot->type_tag = type_tag;
                slot->dirty = 0;
                slot->dirty_lo = 0x7fffffff;
                slot->dirty_hi = 0;
                return VM_STATE_OK;
            }

            static aide_vm_shadow_array* aide_vm_shadow_get(JNIEnv *env, aide_vm_shadow_array *slots, int count, jarray arr, uint8_t type_tag) {
                if (arr == NULL) return NULL;
                int free_slot = -1;
                for (int i = 0; i < count; i++) {
                    if (slots[i].ref != NULL) {
                        if (slots[i].type_tag == type_tag && (*env)->IsSameObject(env, slots[i].ref, arr)) return &slots[i];
                    } else if (free_slot < 0) {
                        free_slot = i;
                    }
                }
                if (free_slot < 0) {
                    free_slot = 0;
                    aide_vm_shadow_release(env, &slots[free_slot]);
                    if ((*env)->ExceptionCheck(env)) return NULL;
                }
                aide_vm_shadow_init(&slots[free_slot]);
                if (aide_vm_shadow_copy_in(env, &slots[free_slot], arr, type_tag) != VM_STATE_OK) return NULL;
                return &slots[free_slot];
            }

            static int aide_vm_shadow_check_index(JNIEnv *env, aide_vm_shadow_array *slot, jint idx) {
                if (slot == NULL) return VM_STATE_EXCEPTION;
                if (idx >= 0 && idx < slot->length) return VM_STATE_OK;
                char msg[96];
                snprintf(msg, sizeof(msg), "index %d out of bounds for length %d", (int)idx, (int)slot->length);
                throw_aioobe(env, msg);
                return VM_STATE_EXCEPTION;
            }

            static int aide_vm_shadow_load(JNIEnv *env, aide_vm_shadow_array *slots, int count, jarray arr, uint8_t type_tag, jint idx, StackValue *out) {
                aide_vm_shadow_array *slot = aide_vm_shadow_get(env, slots, count, arr, type_tag);
                if (aide_vm_shadow_check_index(env, slot, idx) != VM_STATE_OK) return VM_STATE_EXCEPTION;
                switch (type_tag) {
                    case 'Z': out->i = (jint)((jboolean*)slot->data)[idx]; break;
                    case 'B': out->i = (jint)((jbyte*)slot->data)[idx]; break;
                    case 'C': out->i = (jint)((jchar*)slot->data)[idx]; break;
                    case 'S': out->i = (jint)((jshort*)slot->data)[idx]; break;
                    case 'I': out->i = ((jint*)slot->data)[idx]; break;
                    case 'J': out->j = ((jlong*)slot->data)[idx]; break;
                    case 'F': out->f = ((jfloat*)slot->data)[idx]; break;
                    case 'D': out->d = ((jdouble*)slot->data)[idx]; break;
                    default: return VM_STATE_EXCEPTION;
                }
                return VM_STATE_OK;
            }

            static int aide_vm_shadow_store(JNIEnv *env, aide_vm_shadow_array *slots, int count, jarray arr, uint8_t type_tag, jint idx, StackValue value) {
                aide_vm_shadow_array *slot = aide_vm_shadow_get(env, slots, count, arr, type_tag);
                if (aide_vm_shadow_check_index(env, slot, idx) != VM_STATE_OK) return VM_STATE_EXCEPTION;
                switch (type_tag) {
                    case 'Z': ((jboolean*)slot->data)[idx] = (value.i != 0 ? JNI_TRUE : JNI_FALSE); break;
                    case 'B': ((jbyte*)slot->data)[idx] = (jbyte)value.i; break;
                    case 'C': ((jchar*)slot->data)[idx] = (jchar)value.i; break;
                    case 'S': ((jshort*)slot->data)[idx] = (jshort)value.i; break;
                    case 'I': ((jint*)slot->data)[idx] = value.i; break;
                    case 'J': ((jlong*)slot->data)[idx] = value.j; break;
                    case 'F': ((jfloat*)slot->data)[idx] = value.f; break;
                    case 'D': ((jdouble*)slot->data)[idx] = value.d; break;
                    default: return VM_STATE_EXCEPTION;
                }
                slot->dirty = 1;
                if (idx < slot->dirty_lo) slot->dirty_lo = idx;
                if (idx + 1 > slot->dirty_hi) slot->dirty_hi = idx + 1;
                return VM_STATE_OK;
            }

            static int aide_vm_shadow_length(JNIEnv *env, aide_vm_shadow_array *slots, int count, jarray arr, jint *out) {
                if (arr == NULL) return VM_STATE_EXCEPTION;
                for (int i = 0; i < count; i++) {
                    if (slots[i].ref != NULL && (*env)->IsSameObject(env, slots[i].ref, arr)) {
                        *out = slots[i].length;
                        return VM_STATE_OK;
                    }
                }
                *out = (*env)->GetArrayLength(env, arr);
                return (*env)->ExceptionCheck(env) ? VM_STATE_EXCEPTION : VM_STATE_OK;
            }

            static int vm_handle_exception_object(JNIEnv *env, const uint8_t *bc, const vmp_ex_entry *ex_table, int ex_table_count,
                                                  const char **ex_types, int ex_type_count, uint32_t cur_pc,
                                                  jthrowable ex_obj, StackValue *stack, int *sp, const uint8_t **pc) {
                if (ex_obj == NULL) return 0;
                for (int exi = 0; exi < ex_table_count; exi++) {
                    if (cur_pc >= ex_table[exi].start_pc && cur_pc < ex_table[exi].end_pc) {
                        if (ex_table[exi].catch_type_idx == 0xFFFFu) {
                            (*env)->ExceptionClear(env);
                            *sp = 0;
                            stack[(*sp)++].l = (jobject)ex_obj;
                            *pc = bc + ex_table[exi].handler_pc;
                            return 1;
                        }
                        uint16_t tidx = ex_table[exi].catch_type_idx;
                        if ((int)tidx < ex_type_count) {
                            jclass ex_cls = (*env)->FindClass(env, ex_types[tidx]);
                            if (ex_cls == NULL || (*env)->ExceptionCheck(env)) {
                                (*env)->ExceptionClear(env);
                                continue;
                            }
                            if ((*env)->IsInstanceOf(env, ex_obj, ex_cls)) {
                                (*env)->ExceptionClear(env);
                                *sp = 0;
                                stack[(*sp)++].l = (jobject)ex_obj;
                                *pc = bc + ex_table[exi].handler_pc;
                                (*env)->DeleteLocalRef(env, ex_cls);
                                return 1;
                            }
                            (*env)->DeleteLocalRef(env, ex_cls);
                        }
                    }
                }
                return 0;
            }

            static int vm_handle_pending_exception(JNIEnv *env, const uint8_t *bc, const vmp_ex_entry *ex_table, int ex_table_count,
                                                   const char **ex_types, int ex_type_count, uint32_t cur_pc,
                                                   StackValue *stack, int *sp, const uint8_t **pc) {
                jthrowable ex_obj = (*env)->ExceptionOccurred(env);
                return vm_handle_exception_object(env, bc, ex_table, ex_table_count, ex_types, ex_type_count, cur_pc, ex_obj, stack, sp, pc);
            }

            static jclass vm_resolve_class_literal(JNIEnv *env, const char *name) {
                if (name == NULL || name[0] == 0) return NULL;
                if (name[1] == 0) {
                    const char *boxed = NULL;
                    switch (name[0]) {
                        case 'Z': boxed = "java/lang/Boolean"; break;
                        case 'B': boxed = "java/lang/Byte"; break;
                        case 'C': boxed = "java/lang/Character"; break;
                        case 'S': boxed = "java/lang/Short"; break;
                        case 'I': boxed = "java/lang/Integer"; break;
                        case 'J': boxed = "java/lang/Long"; break;
                        case 'F': boxed = "java/lang/Float"; break;
                        case 'D': boxed = "java/lang/Double"; break;
                        case 'V': boxed = "java/lang/Void"; break;
                        default: break;
                    }
                    if (boxed != NULL) {
                        jclass bc = (*env)->FindClass(env, boxed);
                        if (bc == NULL || (*env)->ExceptionCheck(env)) return NULL;
                        jfieldID fid = (*env)->GetStaticFieldID(env, bc, "TYPE", "Ljava/lang/Class;");
                        if (fid == NULL || (*env)->ExceptionCheck(env)) { (*env)->DeleteLocalRef(env, bc); return NULL; }
                        jclass result = (jclass)(*env)->GetStaticObjectField(env, bc, fid);
                        (*env)->DeleteLocalRef(env, bc);
                        return result;
                    }
                }
                return (*env)->FindClass(env, name);
            }

            static jobject vm_new_multi_array(JNIEnv *env, const char *desc, const jint *dims, int depth, int max_depth) {
                if (depth >= max_depth) return NULL;
                jint len = dims[depth];
                if (len < 0) {
                    jclass ex = (*env)->FindClass(env, "java/lang/NegativeArraySizeException");
                    if (ex != NULL) (*env)->ThrowNew(env, ex, "negative array size");
                    if (ex != NULL) (*env)->DeleteLocalRef(env, ex);
                    return NULL;
                }
                int rank = 0;
                while (desc[rank] == '[') rank++;
                const char *leaf = desc + rank;
                int remaining_rank = rank - depth - 1;
                if (remaining_rank == 0 && depth + 1 == max_depth) {
                    switch (*leaf) {
                        case 'Z': return (jobject)(*env)->NewBooleanArray(env, len);
                        case 'B': return (jobject)(*env)->NewByteArray(env, len);
                        case 'C': return (jobject)(*env)->NewCharArray(env, len);
                        case 'S': return (jobject)(*env)->NewShortArray(env, len);
                        case 'I': return (jobject)(*env)->NewIntArray(env, len);
                        case 'J': return (jobject)(*env)->NewLongArray(env, len);
                        case 'F': return (jobject)(*env)->NewFloatArray(env, len);
                        case 'D': return (jobject)(*env)->NewDoubleArray(env, len);
                        default: break;
                    }
                }
                char component_desc[256];
                if (remaining_rank <= 0) {
                    snprintf(component_desc, sizeof(component_desc), "%s", leaf);
                } else {
                    int pos = 0;
                    for (int i = 0; i < remaining_rank && pos < (int)sizeof(component_desc) - 1; i++) component_desc[pos++] = '[';
                    snprintf(component_desc + pos, sizeof(component_desc) - (size_t)pos, "%s", leaf);
                }
                jclass component = (*env)->FindClass(env, component_desc);
                memset(component_desc, 0, sizeof(component_desc));
                if (component == NULL || (*env)->ExceptionCheck(env)) return NULL;
                jobjectArray outer = (*env)->NewObjectArray(env, len, component, NULL);
                (*env)->DeleteLocalRef(env, component);
                if (outer == NULL || (*env)->ExceptionCheck(env)) return (jobject)outer;
                if (depth + 1 < max_depth) {
                    for (jint i = 0; i < len; i++) {
                        jobject child = vm_new_multi_array(env, desc, dims, depth + 1, max_depth);
                        if (child == NULL || (*env)->ExceptionCheck(env)) return (jobject)outer;
                        (*env)->SetObjectArrayElement(env, outer, i, child);
                        (*env)->DeleteLocalRef(env, child);
                        if ((*env)->ExceptionCheck(env)) return (jobject)outer;
                    }
                }
                return (jobject)outer;
            }

            static uint64_t aide_vmp_mix(uint64_t x) {
                x ^= x >> 30; x *= 0xBF58476D1CE4E5B9ULL;
                x ^= x >> 27; x *= 0x94D049BB133111EBULL;
                return x ^ (x >> 31);
            }

            static uint8_t aide_vmp_cipher_byte(const uint8_t *cipher_a, const uint8_t *cipher_b, uint32_t idx) {
                uint8_t mask = (uint8_t)(cipher_b[idx] ^ (uint8_t)(idx * 29u + 7u));
                uint8_t x = (uint8_t)(cipher_a[idx] - (uint8_t)(idx * 17u + 31u));
                return (uint8_t)(x ^ mask);
            }

            static uint64_t aide_vmp_mask_mix(uint64_t salt, uint64_t x) {
                return aide_vmp_mix(x ^ salt);
            }

            static uint64_t aide_vmp_key_word(const uint64_t *key_a, const uint64_t *key_b, uint32_t idx, uint64_t salt) {
                uint32_t rot = (uint32_t)(7u + ((idx * 13u + 11u) % 57u));
                uint64_t add = aide_vmp_mask_mix(salt, ((uint64_t)idx << 32) ^ 0xA24BAED4963EE407ULL);
                uint64_t mask = key_b[idx] ^ aide_vmp_mask_mix(salt, (uint64_t)idx + 0x9E3779B97F4A7C15ULL);
                uint64_t x = key_a[idx] - add;
                return ((x >> rot) | (x << (64u - rot))) ^ mask;
            }

            int aide_vmp_refill(uint8_t *out, const uint8_t *cipher_a, const uint8_t *cipher_b,
                                const uint64_t *key_a, const uint64_t *key_b, uint32_t total,
                                uint64_t salt, uint64_t hash_part_a, uint64_t hash_part_b) {
                for (uint32_t blk = 0; blk * 64 < total; blk++) {
                    uint32_t key_base = blk * 3u;
                    uint64_t k0 = aide_vmp_key_word(key_a, key_b, key_base, salt);
                    uint64_t k1 = aide_vmp_key_word(key_a, key_b, key_base + 1u, salt);
                    uint64_t counter = aide_vmp_key_word(key_a, key_b, key_base + 2u, salt);
                    uint32_t sub[4] = { (uint32_t)(k0>>32), (uint32_t)k0, (uint32_t)(k1>>32), (uint32_t)k1 };
                    uint32_t base = blk * 64;
                    uint32_t end = base + 64; if (end > total) end = total;
                    uint8_t ks[8];
                    for (int i = 0; i < 8; i++) {
                        uint32_t v0 = (uint32_t)(counter >> 32), v1 = (uint32_t)counter;
                        uint32_t s = 0;
                        for (int r = 0; r < 96; r++) {
                            v0 += (((v1 << 4) ^ (v1 >> 5)) + v1) ^ (s + sub[s & 3]);
                            s += 0x9E3779B9u;
                            v1 += (((v0 << 4) ^ (v0 >> 5)) + v0) ^ (s + sub[(s >> 11) & 3]);
                        }
                        ks[0] = (uint8_t)(v0 >> 24); ks[1] = (uint8_t)(v0 >> 16);
                        ks[2] = (uint8_t)(v0 >> 8);  ks[3] = (uint8_t)v0;
                        ks[4] = (uint8_t)(v1 >> 24); ks[5] = (uint8_t)(v1 >> 16);
                        ks[6] = (uint8_t)(v1 >> 8);  ks[7] = (uint8_t)v1;
                        uint32_t off = base + (uint32_t)i * 8u;
                        for (int j = 0; j < 8; j++) {
                            uint32_t o = off + (uint32_t)j;
                            if (o < end) out[o] = aide_vmp_cipher_byte(cipher_a, cipher_b, o) ^ ks[j];
                        }
                        counter = counter + 1;
                    }
                }
                uint64_t h = 0xCBF29CE484222325ULL;
                for (uint32_t i = 0; i < total; i++) {
                    h ^= (uint64_t)(out[i] + (uint8_t)i);
                    h *= 0x100000001B3ULL;
                    h ^= h >> 29;
                }
                uint64_t expected_mask = hash_part_b ^ aide_vmp_mask_mix(salt, 0xBB67AE8584CAA73BULL);
                uint64_t expected_x = hash_part_a - 0xD6E8FEB86659FD93ULL;
                uint64_t expected = ((expected_x >> 17) | (expected_x << 47)) ^ expected_mask;
                if (h != expected) {
                    memset(out, 0, total);
                    return 1;
                }
                return 0;
            }

            static int vm_call_fail(uint32_t reason, uint16_t method_id, uint32_t argc) {
                aide_vm_last_reason = reason;
                aide_vm_last_mid = method_id;
                aide_vm_last_argc = argc;
                return VM_STATE_EXCEPTION;
            }

            static int vm_call_method(JNIEnv *env, jobject thiz, vmp_method_ref *method_refs, int method_ref_count,
                                      uint16_t method_id, StackValue *stack, int *sp, int stack_cap) {
                aide_vm_last_reason = 0;
                aide_vm_last_mid = method_id;
                aide_vm_last_argc = 0;
                if ((int)method_id >= method_ref_count) return vm_call_fail(1u, method_id, 0u);
                vmp_method_ref *mr = &method_refs[method_id];
                const char *p = mr->desc;
                if (p == NULL || *p++ != '(') return vm_call_fail(2u, method_id, 0u);
                const char *args_start = p;
                int argc = 0;
                while (*p && *p != ')') {
                    if (argc >= 255) return vm_call_fail(3u, method_id, (uint32_t)argc);
                    while (*p == '[') p++;
                    if (*p == 'L') { while (*p && *p != ';') p++; if (*p != ';') return vm_call_fail(4u, method_id, (uint32_t)argc); p++; }
                    else if (*p == 'Z' || *p == 'B' || *p == 'C' || *p == 'S' || *p == 'I' || *p == 'J' || *p == 'F' || *p == 'D') p++;
                    else return vm_call_fail(5u, method_id, (uint32_t)argc);
                    argc++;
                }
                aide_vm_last_argc = (uint32_t)argc;
                if (*p != ')') return vm_call_fail(6u, method_id, (uint32_t)argc);
                char ret = *(++p);
                jvalue args[256];
                const char *arg_pos[256];
                p = args_start;
                for (int i = 0; i < argc; i++) {
                    arg_pos[i] = p;
                    while (*p == '[') p++;
                    if (*p == 'L') { while (*p && *p != ';') p++; if (*p != ';') return vm_call_fail(7u, method_id, (uint32_t)argc); p++; }
                    else p++;
                }
                if (*sp < argc) return vm_call_fail(8u, method_id, (uint32_t)argc);
                for (int i = argc - 1; i >= 0; i--) {
                    const char *a = arg_pos[i];
                    while (*a == '[') a++;
                    char t = *arg_pos[i] == '[' ? '[' : *a;
                    StackValue v = stack[--(*sp)];
                    switch (t) {
                        case 'Z': args[i].z = (v.i != 0 ? JNI_TRUE : JNI_FALSE); break;
                        case 'B': args[i].b = (jbyte)v.i; break;
                        case 'C': args[i].c = (jchar)v.i; break;
                        case 'S': args[i].s = (jshort)v.i; break;
                        case 'I': args[i].i = v.i; break;
                        case 'J': args[i].j = v.j; break;
                        case 'F': args[i].f = v.f; break;
                        case 'D': args[i].d = v.d; break;
                        case 'L': case '[': args[i].l = v.l; break;
                        default: return vm_call_fail(9u, method_id, (uint32_t)argc);
                    }
                }
                jobject recv = NULL;
                if (mr->opcode != 184) {
                    if (*sp < 1) return vm_call_fail(10u, method_id, (uint32_t)argc);
                    recv = stack[--(*sp)].l;
                    if (recv == NULL) { throw_npe(env, "invoke null receiver"); return vm_call_fail(11u, method_id, (uint32_t)argc); }
                }
                if (ret != 'V' && *sp >= stack_cap) return vm_call_fail(12u, method_id, (uint32_t)argc);
                if (mr->opcode == 184) {
                    switch (ret) {
                        case 'V': (*env)->CallStaticVoidMethodA(env, mr->cls, mr->mid, args); break;
                        case 'Z': stack[(*sp)++].i = (*env)->CallStaticBooleanMethodA(env, mr->cls, mr->mid, args); break;
                        case 'B': stack[(*sp)++].i = (*env)->CallStaticByteMethodA(env, mr->cls, mr->mid, args); break;
                        case 'C': stack[(*sp)++].i = (*env)->CallStaticCharMethodA(env, mr->cls, mr->mid, args); break;
                        case 'S': stack[(*sp)++].i = (*env)->CallStaticShortMethodA(env, mr->cls, mr->mid, args); break;
                        case 'I': stack[(*sp)++].i = (*env)->CallStaticIntMethodA(env, mr->cls, mr->mid, args); break;
                        case 'J': stack[(*sp)++].j = (*env)->CallStaticLongMethodA(env, mr->cls, mr->mid, args); break;
                        case 'F': stack[(*sp)++].f = (*env)->CallStaticFloatMethodA(env, mr->cls, mr->mid, args); break;
                        case 'D': stack[(*sp)++].d = (*env)->CallStaticDoubleMethodA(env, mr->cls, mr->mid, args); break;
                        case 'L': case '[': stack[(*sp)++].l = (*env)->CallStaticObjectMethodA(env, mr->cls, mr->mid, args); break;
                        default: return vm_call_fail(13u, method_id, (uint32_t)argc);
                    }
                } else if (mr->opcode == 183) {
                    if (strcmp(mr->name, "<init>") == 0) {
                        (*env)->CallNonvirtualVoidMethodA(env, recv, mr->cls, mr->mid, args);
                        if ((*env)->ExceptionCheck(env)) return vm_call_fail(14u, method_id, (uint32_t)argc);
                        return VM_STATE_OK;
                    }
                    switch (ret) {
                        case 'V': (*env)->CallNonvirtualVoidMethodA(env, recv, mr->cls, mr->mid, args); break;
                        case 'Z': stack[(*sp)++].i = (*env)->CallNonvirtualBooleanMethodA(env, recv, mr->cls, mr->mid, args); break;
                        case 'B': stack[(*sp)++].i = (*env)->CallNonvirtualByteMethodA(env, recv, mr->cls, mr->mid, args); break;
                        case 'C': stack[(*sp)++].i = (*env)->CallNonvirtualCharMethodA(env, recv, mr->cls, mr->mid, args); break;
                        case 'S': stack[(*sp)++].i = (*env)->CallNonvirtualShortMethodA(env, recv, mr->cls, mr->mid, args); break;
                        case 'I': stack[(*sp)++].i = (*env)->CallNonvirtualIntMethodA(env, recv, mr->cls, mr->mid, args); break;
                        case 'J': stack[(*sp)++].j = (*env)->CallNonvirtualLongMethodA(env, recv, mr->cls, mr->mid, args); break;
                        case 'F': stack[(*sp)++].f = (*env)->CallNonvirtualFloatMethodA(env, recv, mr->cls, mr->mid, args); break;
                        case 'D': stack[(*sp)++].d = (*env)->CallNonvirtualDoubleMethodA(env, recv, mr->cls, mr->mid, args); break;
                        case 'L': case '[': stack[(*sp)++].l = (*env)->CallNonvirtualObjectMethodA(env, recv, mr->cls, mr->mid, args); break;
                        default: return vm_call_fail(15u, method_id, (uint32_t)argc);
                    }
                } else {
                    switch (ret) {
                        case 'V': (*env)->CallVoidMethodA(env, recv, mr->mid, args); break;
                        case 'Z': stack[(*sp)++].i = (*env)->CallBooleanMethodA(env, recv, mr->mid, args); break;
                        case 'B': stack[(*sp)++].i = (*env)->CallByteMethodA(env, recv, mr->mid, args); break;
                        case 'C': stack[(*sp)++].i = (*env)->CallCharMethodA(env, recv, mr->mid, args); break;
                        case 'S': stack[(*sp)++].i = (*env)->CallShortMethodA(env, recv, mr->mid, args); break;
                        case 'I': stack[(*sp)++].i = (*env)->CallIntMethodA(env, recv, mr->mid, args); break;
                        case 'J': stack[(*sp)++].j = (*env)->CallLongMethodA(env, recv, mr->mid, args); break;
                        case 'F': stack[(*sp)++].f = (*env)->CallFloatMethodA(env, recv, mr->mid, args); break;
                        case 'D': stack[(*sp)++].d = (*env)->CallDoubleMethodA(env, recv, mr->mid, args); break;
                        case 'L': case '[': stack[(*sp)++].l = (*env)->CallObjectMethodA(env, recv, mr->mid, args); break;
                        default: return vm_call_fail(16u, method_id, (uint32_t)argc);
                    }
                }
                if ((*env)->ExceptionCheck(env)) return vm_call_fail(17u, method_id, (uint32_t)argc);
                return VM_STATE_OK;
            }

            static int vm_run(JNIEnv *env, jobject thiz,
                              const uint8_t *bc, uint32_t bc_len,
                              StackValue *locals, int local_count,
                              StackValue *stack, int stack_cap,
                              vmp_bridge_fn *bridges, int bridge_count,
                              vmp_static_field_ref *static_fields, int static_field_count,
                              vmp_static_field_ref *instance_fields, int instance_field_count,
                              vmp_method_ref *method_refs, int method_ref_count,
                              const vmp_ex_entry *ex_table, int ex_table_count,
                              const char **ex_types, int ex_type_count,
                              int method_variant_id,
                              StackValue *out_ret) {
                const uint8_t *pc = bc;
                int sp = 0;
                int vm_state = VM_STATE_OK;
                uint32_t vmp_dispatch_tick = 0;
                aide_vm_shadow_array shadow_arrays[16];
                for (int _sai = 0; _sai < 16; _sai++) aide_vm_shadow_init(&shadow_arrays[_sai]);
                nbsp_perop_reset();
                (void)thiz;

#define VM_RETURN_OK() do { aide_vm_shadow_sync_all(env, shadow_arrays, 16); if ((*env)->ExceptionCheck(env)) return VM_STATE_EXCEPTION; return VM_STATE_OK; } while (0)
#define VM_RETURN_EXCEPTION() do { aide_vm_shadow_sync_all(env, shadow_arrays, 16); return VM_STATE_EXCEPTION; } while (0)
#define VM_HANDLE_PENDING_OR_RETURN() do { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled = vm_handle_pending_exception(env, bc, ex_table, ex_table_count, ex_types, ex_type_count, (uint32_t)(op_pc - bc), stack, &sp, &pc); if (_handled <= 0) return VM_STATE_EXCEPTION; } while (0)

                while (1) {
                    if (pc < bc || (uint32_t)(pc - bc) >= bc_len) {
                        log_debug("[VM] PC out of bounds (offset=%ld)\n", (long)(pc - bc));
                        VM_RETURN_EXCEPTION();
                    }
                    const uint8_t *op_pc = pc;
                    uint8_t op = *pc++;
                    if (((++vmp_dispatch_tick) & AIDE_VMP_PEROP_SAMPLE_MASK) == 0 && nbsp_perop_check_v(method_variant_id) != 0) {
                        log_debug("[VM] anti-debug gate tripped\n");
                        return VM_STATE_EXCEPTION;
                    }
                    switch (op) {
                        case VM_OP_NOP: break;

                        case VM_OP_CONST_I32: {
                            if (sp >= stack_cap) return VM_STATE_EXCEPTION;
                            stack[sp++].i = vm_read_i32(pc); pc += 4;
                            break;
                        }
                        case VM_OP_CONST_I64: {
                            if (sp >= stack_cap) return VM_STATE_EXCEPTION;
                            stack[sp++].j = vm_read_i64(pc); pc += 8;
                            break;
                        }
                        case VM_OP_CONST_F32: {
                            if (sp >= stack_cap) return VM_STATE_EXCEPTION;
                            stack[sp++].f = vm_read_f32(pc); pc += 4;
                            break;
                        }
                        case VM_OP_CONST_F64: {
                            if (sp >= stack_cap) return VM_STATE_EXCEPTION;
                            stack[sp++].d = vm_read_f64(pc); pc += 8;
                            break;
                        }
                        case VM_OP_CONST_NULL: {
                            if (sp >= stack_cap) return VM_STATE_EXCEPTION;
                            stack[sp++].l = NULL;
                            break;
                        }
                        case VM_OP_LOAD_LOCAL: {
                            uint8_t r = *pc++;
                            if ((int)r >= local_count || sp >= stack_cap) { aide_vm_last_reason = ((int)r >= local_count) ? 30u : 31u; aide_vm_last_mid = r; aide_vm_last_argc = (uint32_t)local_count; return VM_STATE_EXCEPTION; }
                            stack[sp++] = locals[r];
                            break;
                        }
                        case VM_OP_STORE_LOCAL: {
                            uint8_t r = *pc++;
                            if ((int)r >= local_count || sp <= 0) { aide_vm_last_reason = ((int)r >= local_count) ? 32u : 33u; aide_vm_last_mid = r; aide_vm_last_argc = (uint32_t)local_count; return VM_STATE_EXCEPTION; }
                            locals[r] = stack[--sp];
                            break;
                        }
                        case VM_OP_IINC: {
                            uint8_t r = *pc++;
                            int16_t inc = vm_read_i16(pc); pc += 2;
                            if ((int)r >= local_count) { aide_vm_last_reason = 34u; aide_vm_last_mid = r; aide_vm_last_argc = (uint32_t)local_count; return VM_STATE_EXCEPTION; }
                            locals[r].i += (jint)inc;
                            break;
                        }
                        case VM_OP_POP_N: {
                            uint8_t n = *pc++;
                            if (sp < (int)n) return VM_STATE_EXCEPTION;
                            sp -= (int)n;
                            break;
                        }
                        case VM_OP_DUP: {
                            if (sp < 1 || sp >= stack_cap) return VM_STATE_EXCEPTION;
                            stack[sp] = stack[sp - 1];
                            sp++;
                            break;
                        }
                        case VM_OP_DUP_X1: {
                            if (sp < 2 || sp >= stack_cap) return VM_STATE_EXCEPTION;
                            StackValue v1 = stack[sp - 1], v2 = stack[sp - 2];
                            stack[sp - 2] = v1;
                            stack[sp - 1] = v2;
                            stack[sp++] = v1;
                            break;
                        }
                        case VM_OP_DUP_X2: {
                            uint8_t f = *pc++;
                            if (f == 0) { if (sp < 3 || sp >= stack_cap) return VM_STATE_EXCEPTION; StackValue v1=stack[sp-1], v2=stack[sp-2], v3=stack[sp-3]; stack[sp-3]=v1; stack[sp-2]=v3; stack[sp-1]=v2; stack[sp++]=v1; }
                            else if (f == 1) { if (sp < 2 || sp >= stack_cap) return VM_STATE_EXCEPTION; StackValue v1=stack[sp-1], v2=stack[sp-2]; stack[sp-2]=v1; stack[sp-1]=v2; stack[sp++]=v1; }
                            else return VM_STATE_EXCEPTION;
                            break;
                        }
                        case VM_OP_DUP2: {
                            uint8_t f = *pc++;
                            if (f == 0) { if (sp < 2 || sp + 2 > stack_cap) return VM_STATE_EXCEPTION; StackValue v1=stack[sp-1], v2=stack[sp-2]; stack[sp++]=v2; stack[sp++]=v1; }
                            else if (f == 1) { if (sp < 1 || sp >= stack_cap) return VM_STATE_EXCEPTION; stack[sp]=stack[sp-1]; sp++; }
                            else return VM_STATE_EXCEPTION;
                            break;
                        }
                        case VM_OP_DUP2_X1: {
                            uint8_t f = *pc++;
                            if (f == 0) { if (sp < 3 || sp + 2 > stack_cap) return VM_STATE_EXCEPTION; StackValue v1=stack[sp-1], v2=stack[sp-2], v3=stack[sp-3]; stack[sp-3]=v2; stack[sp-2]=v1; stack[sp-1]=v3; stack[sp++]=v2; stack[sp++]=v1; }
                            else if (f == 1) { if (sp < 2 || sp >= stack_cap) return VM_STATE_EXCEPTION; StackValue v1=stack[sp-1], v2=stack[sp-2]; stack[sp-2]=v1; stack[sp-1]=v2; stack[sp++]=v1; }
                            else return VM_STATE_EXCEPTION;
                            break;
                        }
                        case VM_OP_DUP2_X2: {
                            uint8_t f = *pc++;
                            if (f == 0) { if (sp < 4 || sp + 2 > stack_cap) return VM_STATE_EXCEPTION; StackValue v1=stack[sp-1], v2=stack[sp-2], v3=stack[sp-3], v4=stack[sp-4]; stack[sp-4]=v2; stack[sp-3]=v1; stack[sp-2]=v4; stack[sp-1]=v3; stack[sp++]=v2; stack[sp++]=v1; }
                            else if (f == 1) { if (sp < 3 || sp + 2 > stack_cap) return VM_STATE_EXCEPTION; StackValue v1=stack[sp-1], v2=stack[sp-2], v3=stack[sp-3]; stack[sp-3]=v2; stack[sp-2]=v1; stack[sp-1]=v3; stack[sp++]=v2; stack[sp++]=v1; }
                            else if (f == 2) { if (sp < 3 || sp >= stack_cap) return VM_STATE_EXCEPTION; StackValue v1=stack[sp-1], v2=stack[sp-2], v3=stack[sp-3]; stack[sp-3]=v1; stack[sp-2]=v3; stack[sp-1]=v2; stack[sp++]=v1; }
                            else if (f == 3) { if (sp < 2 || sp >= stack_cap) return VM_STATE_EXCEPTION; StackValue v1=stack[sp-1], v2=stack[sp-2]; stack[sp-2]=v1; stack[sp-1]=v2; stack[sp++]=v1; }
                            else return VM_STATE_EXCEPTION;
                            break;
                        }
                        case VM_OP_SWAP: {
                            if (sp < 2) return VM_STATE_EXCEPTION;
                            StackValue t = stack[sp - 1];
                            stack[sp - 1] = stack[sp - 2];
                            stack[sp - 2] = t;
                            break;
                        }

                        case VM_OP_IADD:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].i = stack[sp-1].i + stack[sp].i; break; }
                        case VM_OP_ISUB:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].i = stack[sp-1].i - stack[sp].i; break; }
                        case VM_OP_IMUL:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].i = stack[sp-1].i * stack[sp].i; break; }
                        case VM_OP_IDIV:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; jint a=stack[sp-1].i,b=stack[sp].i; if (b == 0) { vm_throw_arith(env, "/ by zero"); VM_HANDLE_PENDING_OR_RETURN(); break; } stack[sp-1].i = (a == (jint)0x80000000 && b == -1) ? a : (a / b); break; }
                        case VM_OP_IREM:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; jint a=stack[sp-1].i,b=stack[sp].i; if (b == 0) { vm_throw_arith(env, "/ by zero"); VM_HANDLE_PENDING_OR_RETURN(); break; } stack[sp-1].i = (a == (jint)0x80000000 && b == -1) ? 0 : (a % b); break; }
                        case VM_OP_IAND:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].i = stack[sp-1].i & stack[sp].i; break; }
                        case VM_OP_IOR:   { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].i = stack[sp-1].i | stack[sp].i; break; }
                        case VM_OP_IXOR:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].i = stack[sp-1].i ^ stack[sp].i; break; }
                        case VM_OP_ISHL:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].i = stack[sp-1].i << (stack[sp].i & 0x1F); break; }
                        case VM_OP_ISHR:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].i = stack[sp-1].i >> (stack[sp].i & 0x1F); break; }
                        case VM_OP_IUSHR: { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].i = (jint)((uint32_t)stack[sp-1].i >> (stack[sp].i & 0x1F)); break; }
                        case VM_OP_INEG:  { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].i = -stack[sp-1].i; break; }

                        case VM_OP_LADD:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].j = stack[sp-1].j + stack[sp].j; break; }
                        case VM_OP_LSUB:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].j = stack[sp-1].j - stack[sp].j; break; }
                        case VM_OP_LMUL:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].j = stack[sp-1].j * stack[sp].j; break; }
                        case VM_OP_LDIV:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; jlong a=stack[sp-1].j,b=stack[sp].j; if (b == 0) { vm_throw_arith(env, "/ by zero"); VM_HANDLE_PENDING_OR_RETURN(); break; } stack[sp-1].j = (a == (jlong)0x8000000000000000ULL && b == -1) ? a : (a / b); break; }
                        case VM_OP_LREM:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; jlong a=stack[sp-1].j,b=stack[sp].j; if (b == 0) { vm_throw_arith(env, "/ by zero"); VM_HANDLE_PENDING_OR_RETURN(); break; } stack[sp-1].j = (a == (jlong)0x8000000000000000ULL && b == -1) ? 0 : (a % b); break; }
                        case VM_OP_LAND:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].j = stack[sp-1].j & stack[sp].j; break; }
                        case VM_OP_LOR:   { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].j = stack[sp-1].j | stack[sp].j; break; }
                        case VM_OP_LXOR:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].j = stack[sp-1].j ^ stack[sp].j; break; }
                        case VM_OP_LSHL:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].j = stack[sp-1].j << (stack[sp].i & 0x3F); break; }
                        case VM_OP_LSHR:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].j = stack[sp-1].j >> (stack[sp].i & 0x3F); break; }
                        case VM_OP_LUSHR: { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].j = (jlong)((uint64_t)stack[sp-1].j >> (stack[sp].i & 0x3F)); break; }
                        case VM_OP_LNEG:  { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].j = -stack[sp-1].j; break; }

                        case VM_OP_FADD: { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].f = stack[sp-1].f + stack[sp].f; break; }
                        case VM_OP_FSUB: { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].f = stack[sp-1].f - stack[sp].f; break; }
                        case VM_OP_FMUL: { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].f = stack[sp-1].f * stack[sp].f; break; }
                        case VM_OP_FDIV: { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].f = stack[sp-1].f / stack[sp].f; break; }
                        case VM_OP_FREM: { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].f = (jfloat)fmod(stack[sp-1].f, stack[sp].f); break; }
                        case VM_OP_FNEG: { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].f = -stack[sp-1].f; break; }

                        case VM_OP_DADD: { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].d = stack[sp-1].d + stack[sp].d; break; }
                        case VM_OP_DSUB: { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].d = stack[sp-1].d - stack[sp].d; break; }
                        case VM_OP_DMUL: { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].d = stack[sp-1].d * stack[sp].d; break; }
                        case VM_OP_DDIV: { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].d = stack[sp-1].d / stack[sp].d; break; }
                        case VM_OP_DREM: { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].d = fmod(stack[sp-1].d, stack[sp].d); break; }
                        case VM_OP_DNEG: { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].d = -stack[sp-1].d; break; }

                        case VM_OP_LCMP: {
                            if (sp < 2) return VM_STATE_EXCEPTION;
                            sp--;
                            jlong x = stack[sp-1].j, y = stack[sp].j;
                            stack[sp-1].i = x > y ? 1 : (x == y ? 0 : -1);
                            break;
                        }
                        case VM_OP_FCMPL: case VM_OP_FCMPG: {
                            if (sp < 2) return VM_STATE_EXCEPTION;
                            sp--;
                            jfloat x = stack[sp-1].f, y = stack[sp].f;
                            if (x > y) stack[sp-1].i = 1;
                            else if (x == y) stack[sp-1].i = 0;
                            else if (x < y) stack[sp-1].i = -1;
                            else stack[sp-1].i = (op == VM_OP_FCMPG) ? 1 : -1;
                            break;
                        }
                        case VM_OP_DCMPL: case VM_OP_DCMPG: {
                            if (sp < 2) return VM_STATE_EXCEPTION;
                            sp--;
                            jdouble x = stack[sp-1].d, y = stack[sp].d;
                            if (x > y) stack[sp-1].i = 1;
                            else if (x == y) stack[sp-1].i = 0;
                            else if (x < y) stack[sp-1].i = -1;
                            else stack[sp-1].i = (op == VM_OP_DCMPG) ? 1 : -1;
                            break;
                        }

                        case VM_OP_I2L: { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].j = (jlong)stack[sp-1].i; break; }
                        case VM_OP_I2F: { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].f = (jfloat)stack[sp-1].i; break; }
                        case VM_OP_I2D: { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].d = (jdouble)stack[sp-1].i; break; }
                        case VM_OP_L2I: { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].i = (jint)stack[sp-1].j; break; }
                        case VM_OP_L2F: { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].f = (jfloat)stack[sp-1].j; break; }
                        case VM_OP_L2D: { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].d = (jdouble)stack[sp-1].j; break; }
                        case VM_OP_F2I: { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].i = (jint)stack[sp-1].f; break; }
                        case VM_OP_F2L: { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].j = (jlong)stack[sp-1].f; break; }
                        case VM_OP_F2D: { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].d = (jdouble)stack[sp-1].f; break; }
                        case VM_OP_D2I: { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].i = (jint)stack[sp-1].d; break; }
                        case VM_OP_D2L: { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].j = (jlong)stack[sp-1].d; break; }
                        case VM_OP_D2F: { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].f = (jfloat)stack[sp-1].d; break; }
                        case VM_OP_I2B: { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].i = (jint)(jbyte)stack[sp-1].i; break; }
                        case VM_OP_I2C: { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].i = (jint)(jchar)stack[sp-1].i; break; }
                        case VM_OP_I2S: { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].i = (jint)(jshort)stack[sp-1].i; break; }

                        case VM_OP_GOTO: {
                            uint16_t t = vm_read_u16(pc);
                            pc = bc + t;
                            break;
                        }
                        case VM_OP_IFEQ: { if (sp < 1) return VM_STATE_EXCEPTION; jint v=stack[--sp].i; uint16_t t=vm_read_u16(pc); pc+=2; if (v == 0) pc = bc + t; break; }
                        case VM_OP_IFNE: { if (sp < 1) return VM_STATE_EXCEPTION; jint v=stack[--sp].i; uint16_t t=vm_read_u16(pc); pc+=2; if (v != 0) pc = bc + t; break; }
                        case VM_OP_IFLT: { if (sp < 1) return VM_STATE_EXCEPTION; jint v=stack[--sp].i; uint16_t t=vm_read_u16(pc); pc+=2; if (v <  0) pc = bc + t; break; }
                        case VM_OP_IFGE: { if (sp < 1) return VM_STATE_EXCEPTION; jint v=stack[--sp].i; uint16_t t=vm_read_u16(pc); pc+=2; if (v >= 0) pc = bc + t; break; }
                        case VM_OP_IFGT: { if (sp < 1) return VM_STATE_EXCEPTION; jint v=stack[--sp].i; uint16_t t=vm_read_u16(pc); pc+=2; if (v >  0) pc = bc + t; break; }
                        case VM_OP_IFLE: { if (sp < 1) return VM_STATE_EXCEPTION; jint v=stack[--sp].i; uint16_t t=vm_read_u16(pc); pc+=2; if (v <= 0) pc = bc + t; break; }
                        case VM_OP_IF_ICMPEQ: { if (sp < 2) return VM_STATE_EXCEPTION; jint b=stack[--sp].i,a=stack[--sp].i; uint16_t t=vm_read_u16(pc); pc+=2; if (a == b) pc = bc + t; break; }
                        case VM_OP_IF_ICMPNE: { if (sp < 2) return VM_STATE_EXCEPTION; jint b=stack[--sp].i,a=stack[--sp].i; uint16_t t=vm_read_u16(pc); pc+=2; if (a != b) pc = bc + t; break; }
                        case VM_OP_IF_ICMPLT: { if (sp < 2) return VM_STATE_EXCEPTION; jint b=stack[--sp].i,a=stack[--sp].i; uint16_t t=vm_read_u16(pc); pc+=2; if (a <  b) pc = bc + t; break; }
                        case VM_OP_IF_ICMPGE: { if (sp < 2) return VM_STATE_EXCEPTION; jint b=stack[--sp].i,a=stack[--sp].i; uint16_t t=vm_read_u16(pc); pc+=2; if (a >= b) pc = bc + t; break; }
                        case VM_OP_IF_ICMPGT: { if (sp < 2) return VM_STATE_EXCEPTION; jint b=stack[--sp].i,a=stack[--sp].i; uint16_t t=vm_read_u16(pc); pc+=2; if (a >  b) pc = bc + t; break; }
                        case VM_OP_IF_ICMPLE: { if (sp < 2) return VM_STATE_EXCEPTION; jint b=stack[--sp].i,a=stack[--sp].i; uint16_t t=vm_read_u16(pc); pc+=2; if (a <= b) pc = bc + t; break; }
                        case VM_OP_IF_ACMPEQ: {
                            if (sp < 2) return VM_STATE_EXCEPTION;
                            jobject b=stack[--sp].l,a=stack[--sp].l; uint16_t t=vm_read_u16(pc); pc+=2;
                            if ((*env)->IsSameObject(env, a, b)) pc = bc + t;
                            break;
                        }
                        case VM_OP_IF_ACMPNE: {
                            if (sp < 2) return VM_STATE_EXCEPTION;
                            jobject b=stack[--sp].l,a=stack[--sp].l; uint16_t t=vm_read_u16(pc); pc+=2;
                            if (!(*env)->IsSameObject(env, a, b)) pc = bc + t;
                            break;
                        }
                        case VM_OP_IFNULL:    { if (sp < 1) return VM_STATE_EXCEPTION; jobject v=stack[--sp].l; uint16_t t=vm_read_u16(pc); pc+=2; if (v == NULL) pc = bc + t; break; }
                        case VM_OP_IFNONNULL: { if (sp < 1) return VM_STATE_EXCEPTION; jobject v=stack[--sp].l; uint16_t t=vm_read_u16(pc); pc+=2; if (v != NULL) pc = bc + t; break; }

                        case VM_OP_TABLESWITCH: {
                            if (sp < 1) return VM_STATE_EXCEPTION;
                            jint key = stack[--sp].i;
                            uint16_t tableId = vm_read_u16(pc); pc += 2;
                            const uint8_t *tp = bc + tableId;
                            uint16_t deflt = vm_read_u16(tp); tp += 2;
                            int32_t low  = vm_read_i32(tp); tp += 4;
                            int32_t high = vm_read_i32(tp); tp += 4;
                            if (key < low || key > high) pc = bc + deflt;
                            else pc = bc + vm_read_u16(tp + (key - low) * 2);
                            break;
                        }
                        case VM_OP_LOOKUPSWITCH: {
                            if (sp < 1) return VM_STATE_EXCEPTION;
                            jint key = stack[--sp].i;
                            uint16_t tableId = vm_read_u16(pc); pc += 2;
                            const uint8_t *tp = bc + tableId;
                            uint16_t deflt = vm_read_u16(tp); tp += 2;
                            uint16_t count = vm_read_u16(tp); tp += 2;
                            uint16_t target = deflt;
                            for (uint16_t i = 0; i < count; i++) {
                                int32_t k = vm_read_i32(tp); tp += 4;
                                uint16_t t = vm_read_u16(tp); tp += 2;
                                if (k == key) { target = t; break; }
                            }
                            pc = bc + target;
                            break;
                        }

                        case VM_OP_GETSTATIC_I: {
                            uint16_t fid=vm_read_u16(pc); pc+=2;
                            if ((int)fid>=static_field_count || sp>=stack_cap) return VM_STATE_EXCEPTION;
                            vmp_static_field_ref *fr=&static_fields[fid];
                            switch (fr->desc[0]) {
                                case 'Z': stack[sp++].i=(jint)(*env)->GetStaticBooleanField(env, fr->cls, fr->fid); break;
                                case 'B': stack[sp++].i=(jint)(*env)->GetStaticByteField(env, fr->cls, fr->fid); break;
                                case 'C': stack[sp++].i=(jint)(*env)->GetStaticCharField(env, fr->cls, fr->fid); break;
                                case 'S': stack[sp++].i=(jint)(*env)->GetStaticShortField(env, fr->cls, fr->fid); break;
                                default:  stack[sp++].i=(*env)->GetStaticIntField(env, fr->cls, fr->fid); break;
                            }
                            if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }
                            break;
                        }
                        case VM_OP_PUTSTATIC_I: {
                            uint16_t fid=vm_read_u16(pc); pc+=2;
                            if ((int)fid>=static_field_count || sp<1) return VM_STATE_EXCEPTION;
                            vmp_static_field_ref *fr=&static_fields[fid];
                            jint v=stack[--sp].i;
                            switch (fr->desc[0]) {
                                case 'Z': (*env)->SetStaticBooleanField(env, fr->cls, fr->fid, (v != 0 ? JNI_TRUE : JNI_FALSE)); break;
                                case 'B': (*env)->SetStaticByteField(env, fr->cls, fr->fid, (jbyte)v); break;
                                case 'C': (*env)->SetStaticCharField(env, fr->cls, fr->fid, (jchar)v); break;
                                case 'S': (*env)->SetStaticShortField(env, fr->cls, fr->fid, (jshort)v); break;
                                default:  (*env)->SetStaticIntField(env, fr->cls, fr->fid, v); break;
                            }
                            if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }
                            break;
                        }
                        case VM_OP_GETSTATIC_L: { uint16_t fid=vm_read_u16(pc); pc+=2; if ((int)fid>=static_field_count || sp>=stack_cap) return VM_STATE_EXCEPTION; stack[sp++].j=(*env)->GetStaticLongField(env, static_fields[fid].cls, static_fields[fid].fid); if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; } break; }
                        case VM_OP_PUTSTATIC_L: { uint16_t fid=vm_read_u16(pc); pc+=2; if ((int)fid>=static_field_count || sp<1) return VM_STATE_EXCEPTION; (*env)->SetStaticLongField(env, static_fields[fid].cls, static_fields[fid].fid, stack[--sp].j); if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; } break; }
                        case VM_OP_GETSTATIC_F: { uint16_t fid=vm_read_u16(pc); pc+=2; if ((int)fid>=static_field_count || sp>=stack_cap) return VM_STATE_EXCEPTION; stack[sp++].f=(*env)->GetStaticFloatField(env, static_fields[fid].cls, static_fields[fid].fid); if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; } break; }
                        case VM_OP_PUTSTATIC_F: { uint16_t fid=vm_read_u16(pc); pc+=2; if ((int)fid>=static_field_count || sp<1) return VM_STATE_EXCEPTION; (*env)->SetStaticFloatField(env, static_fields[fid].cls, static_fields[fid].fid, stack[--sp].f); if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; } break; }
                        case VM_OP_GETSTATIC_D: { uint16_t fid=vm_read_u16(pc); pc+=2; if ((int)fid>=static_field_count || sp>=stack_cap) return VM_STATE_EXCEPTION; stack[sp++].d=(*env)->GetStaticDoubleField(env, static_fields[fid].cls, static_fields[fid].fid); if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; } break; }
                        case VM_OP_PUTSTATIC_D: { uint16_t fid=vm_read_u16(pc); pc+=2; if ((int)fid>=static_field_count || sp<1) return VM_STATE_EXCEPTION; (*env)->SetStaticDoubleField(env, static_fields[fid].cls, static_fields[fid].fid, stack[--sp].d); if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; } break; }
                        case VM_OP_GETSTATIC_A: { uint16_t fid=vm_read_u16(pc); pc+=2; if ((int)fid>=static_field_count || sp>=stack_cap) return VM_STATE_EXCEPTION; stack[sp++].l=(*env)->GetStaticObjectField(env, static_fields[fid].cls, static_fields[fid].fid); if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; } break; }
                        case VM_OP_PUTSTATIC_A: { uint16_t fid=vm_read_u16(pc); pc+=2; if ((int)fid>=static_field_count || sp<1) return VM_STATE_EXCEPTION; aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; } (*env)->SetStaticObjectField(env, static_fields[fid].cls, static_fields[fid].fid, stack[--sp].l); if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; } break; }
                        case VM_OP_GETFIELD: {
                            uint16_t fid=vm_read_u16(pc); pc+=2;
                            if ((int)fid>=instance_field_count || sp<1 || sp>=stack_cap) return VM_STATE_EXCEPTION;
                            vmp_static_field_ref *fr=&instance_fields[fid];
                            jobject o=stack[--sp].l;
                            if (o==NULL) { throw_npe(env, "field null"); VM_HANDLE_PENDING_OR_RETURN(); continue; }
                            switch (fr->desc[0]) {
                                case 'Z': stack[sp++].i=(*env)->GetBooleanField(env,o,fr->fid); break;
                                case 'B': stack[sp++].i=(*env)->GetByteField(env,o,fr->fid); break;
                                case 'C': stack[sp++].i=(*env)->GetCharField(env,o,fr->fid); break;
                                case 'S': stack[sp++].i=(*env)->GetShortField(env,o,fr->fid); break;
                                case 'I': stack[sp++].i=(*env)->GetIntField(env,o,fr->fid); break;
                                case 'J': stack[sp++].j=(*env)->GetLongField(env,o,fr->fid); break;
                                case 'F': stack[sp++].f=(*env)->GetFloatField(env,o,fr->fid); break;
                                case 'D': stack[sp++].d=(*env)->GetDoubleField(env,o,fr->fid); break;
                                case 'L': case '[': stack[sp++].l=(*env)->GetObjectField(env,o,fr->fid); break;
                                default: return VM_STATE_EXCEPTION;
                            }
                            if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }
                            break;
                        }
                        case VM_OP_PUTFIELD: {
                            uint16_t fid=vm_read_u16(pc); pc+=2;
                            if ((int)fid>=instance_field_count || sp<2) return VM_STATE_EXCEPTION;
                            vmp_static_field_ref *fr=&instance_fields[fid];
                            StackValue v=stack[--sp];
                            jobject o=stack[--sp].l;
                            if (o==NULL) { throw_npe(env, "field null"); VM_HANDLE_PENDING_OR_RETURN(); continue; }
                            if (fr->desc[0]=='L' || fr->desc[0]=='[') {
                                aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16);
                                if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }
                            }
                            switch (fr->desc[0]) {
                                case 'Z': (*env)->SetBooleanField(env,o,fr->fid,(v.i != 0 ? JNI_TRUE : JNI_FALSE)); break;
                                case 'B': (*env)->SetByteField(env,o,fr->fid,(jbyte)v.i); break;
                                case 'C': (*env)->SetCharField(env,o,fr->fid,(jchar)v.i); break;
                                case 'S': (*env)->SetShortField(env,o,fr->fid,(jshort)v.i); break;
                                case 'I': (*env)->SetIntField(env,o,fr->fid,v.i); break;
                                case 'J': (*env)->SetLongField(env,o,fr->fid,v.j); break;
                                case 'F': (*env)->SetFloatField(env,o,fr->fid,v.f); break;
                                case 'D': (*env)->SetDoubleField(env,o,fr->fid,v.d); break;
                                case 'L': case '[': (*env)->SetObjectField(env,o,fr->fid,v.l); break;
                                default: return VM_STATE_EXCEPTION;
                            }
                            if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }
                            break;
                        }
                        case VM_OP_IALOAD: { if (sp < 2) return VM_STATE_EXCEPTION; jint idx=stack[--sp].i; jintArray arr=(jintArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, "array null"); VM_HANDLE_PENDING_OR_RETURN(); continue; } if (sp>=stack_cap) return VM_STATE_EXCEPTION; StackValue v; memset(&v,0,sizeof(v)); if (aide_vm_shadow_load(env, shadow_arrays, 16, (jarray)arr, 'I', idx, &v) != VM_STATE_OK) { VM_HANDLE_PENDING_OR_RETURN(); continue; } stack[sp++].i=v.i; break; }
                        case VM_OP_LALOAD: { if (sp < 2) return VM_STATE_EXCEPTION; jint idx=stack[--sp].i; jlongArray arr=(jlongArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, "array null"); VM_HANDLE_PENDING_OR_RETURN(); continue; } if (sp>=stack_cap) return VM_STATE_EXCEPTION; StackValue v; memset(&v,0,sizeof(v)); if (aide_vm_shadow_load(env, shadow_arrays, 16, (jarray)arr, 'J', idx, &v) != VM_STATE_OK) { VM_HANDLE_PENDING_OR_RETURN(); continue; } stack[sp++].j=v.j; break; }
                        case VM_OP_FALOAD: { if (sp < 2) return VM_STATE_EXCEPTION; jint idx=stack[--sp].i; jfloatArray arr=(jfloatArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, "array null"); VM_HANDLE_PENDING_OR_RETURN(); continue; } if (sp>=stack_cap) return VM_STATE_EXCEPTION; StackValue v; memset(&v,0,sizeof(v)); if (aide_vm_shadow_load(env, shadow_arrays, 16, (jarray)arr, 'F', idx, &v) != VM_STATE_OK) { VM_HANDLE_PENDING_OR_RETURN(); continue; } stack[sp++].f=v.f; break; }
                        case VM_OP_DALOAD: { if (sp < 2) return VM_STATE_EXCEPTION; jint idx=stack[--sp].i; jdoubleArray arr=(jdoubleArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, "array null"); VM_HANDLE_PENDING_OR_RETURN(); continue; } if (sp>=stack_cap) return VM_STATE_EXCEPTION; StackValue v; memset(&v,0,sizeof(v)); if (aide_vm_shadow_load(env, shadow_arrays, 16, (jarray)arr, 'D', idx, &v) != VM_STATE_OK) { VM_HANDLE_PENDING_OR_RETURN(); continue; } stack[sp++].d=v.d; break; }
                        case VM_OP_AALOAD: { if (sp < 2) return VM_STATE_EXCEPTION; jint idx=stack[--sp].i; jobjectArray arr=(jobjectArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, "array null"); VM_HANDLE_PENDING_OR_RETURN(); continue; } if (sp>=stack_cap) return VM_STATE_EXCEPTION; jobject v=(*env)->GetObjectArrayElement(env, arr, idx); if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; } stack[sp++].l=v; break; }
                        case VM_OP_BALOAD: { if (sp < 2) return VM_STATE_EXCEPTION; jint idx=stack[--sp].i; jbyteArray arr=(jbyteArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, "array null"); VM_HANDLE_PENDING_OR_RETURN(); continue; } if (sp>=stack_cap) return VM_STATE_EXCEPTION; StackValue v; memset(&v,0,sizeof(v)); uint8_t tag=aide_is_boolean_array(env,(jarray)arr)?'Z':'B'; if (aide_vm_shadow_load(env, shadow_arrays, 16, (jarray)arr, tag, idx, &v) != VM_STATE_OK) { VM_HANDLE_PENDING_OR_RETURN(); continue; } stack[sp++].i=v.i; break; }
                        case VM_OP_CALOAD: { if (sp < 2) return VM_STATE_EXCEPTION; jint idx=stack[--sp].i; jcharArray arr=(jcharArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, "array null"); VM_HANDLE_PENDING_OR_RETURN(); continue; } if (sp>=stack_cap) return VM_STATE_EXCEPTION; StackValue v; memset(&v,0,sizeof(v)); if (aide_vm_shadow_load(env, shadow_arrays, 16, (jarray)arr, 'C', idx, &v) != VM_STATE_OK) { VM_HANDLE_PENDING_OR_RETURN(); continue; } stack[sp++].i=v.i; break; }
                        case VM_OP_SALOAD: { if (sp < 2) return VM_STATE_EXCEPTION; jint idx=stack[--sp].i; jshortArray arr=(jshortArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, "array null"); VM_HANDLE_PENDING_OR_RETURN(); continue; } if (sp>=stack_cap) return VM_STATE_EXCEPTION; StackValue v; memset(&v,0,sizeof(v)); if (aide_vm_shadow_load(env, shadow_arrays, 16, (jarray)arr, 'S', idx, &v) != VM_STATE_OK) { VM_HANDLE_PENDING_OR_RETURN(); continue; } stack[sp++].i=v.i; break; }
                        case VM_OP_IASTORE: { if (sp < 3) return VM_STATE_EXCEPTION; StackValue v; memset(&v,0,sizeof(v)); v.i=stack[--sp].i; jint idx=stack[--sp].i; jintArray arr=(jintArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, "array null"); VM_HANDLE_PENDING_OR_RETURN(); continue; } if (aide_vm_shadow_store(env, shadow_arrays, 16, (jarray)arr, 'I', idx, v) != VM_STATE_OK) { VM_HANDLE_PENDING_OR_RETURN(); continue; } break; }
                        case VM_OP_LASTORE: { if (sp < 3) return VM_STATE_EXCEPTION; StackValue v; memset(&v,0,sizeof(v)); v.j=stack[--sp].j; jint idx=stack[--sp].i; jlongArray arr=(jlongArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, "array null"); VM_HANDLE_PENDING_OR_RETURN(); continue; } if (aide_vm_shadow_store(env, shadow_arrays, 16, (jarray)arr, 'J', idx, v) != VM_STATE_OK) { VM_HANDLE_PENDING_OR_RETURN(); continue; } break; }
                        case VM_OP_FASTORE: { if (sp < 3) return VM_STATE_EXCEPTION; StackValue v; memset(&v,0,sizeof(v)); v.f=stack[--sp].f; jint idx=stack[--sp].i; jfloatArray arr=(jfloatArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, "array null"); VM_HANDLE_PENDING_OR_RETURN(); continue; } if (aide_vm_shadow_store(env, shadow_arrays, 16, (jarray)arr, 'F', idx, v) != VM_STATE_OK) { VM_HANDLE_PENDING_OR_RETURN(); continue; } break; }
                        case VM_OP_DASTORE: { if (sp < 3) return VM_STATE_EXCEPTION; StackValue v; memset(&v,0,sizeof(v)); v.d=stack[--sp].d; jint idx=stack[--sp].i; jdoubleArray arr=(jdoubleArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, "array null"); VM_HANDLE_PENDING_OR_RETURN(); continue; } if (aide_vm_shadow_store(env, shadow_arrays, 16, (jarray)arr, 'D', idx, v) != VM_STATE_OK) { VM_HANDLE_PENDING_OR_RETURN(); continue; } break; }
                        case VM_OP_AASTORE: { if (sp < 3) return VM_STATE_EXCEPTION; jobject v=stack[--sp].l; jint idx=stack[--sp].i; jobjectArray arr=(jobjectArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, "array null"); VM_HANDLE_PENDING_OR_RETURN(); continue; } aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; } (*env)->SetObjectArrayElement(env, arr, idx, v); if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; } break; }
                        case VM_OP_BASTORE: { if (sp < 3) return VM_STATE_EXCEPTION; StackValue v; memset(&v,0,sizeof(v)); v.i=stack[--sp].i; jint idx=stack[--sp].i; jbyteArray arr=(jbyteArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, "array null"); VM_HANDLE_PENDING_OR_RETURN(); continue; } uint8_t tag=aide_is_boolean_array(env,(jarray)arr)?'Z':'B'; if (aide_vm_shadow_store(env, shadow_arrays, 16, (jarray)arr, tag, idx, v) != VM_STATE_OK) { VM_HANDLE_PENDING_OR_RETURN(); continue; } break; }
                        case VM_OP_CASTORE: { if (sp < 3) return VM_STATE_EXCEPTION; StackValue v; memset(&v,0,sizeof(v)); v.i=stack[--sp].i; jint idx=stack[--sp].i; jcharArray arr=(jcharArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, "array null"); VM_HANDLE_PENDING_OR_RETURN(); continue; } if (aide_vm_shadow_store(env, shadow_arrays, 16, (jarray)arr, 'C', idx, v) != VM_STATE_OK) { VM_HANDLE_PENDING_OR_RETURN(); continue; } break; }
                        case VM_OP_SASTORE: { if (sp < 3) return VM_STATE_EXCEPTION; StackValue v; memset(&v,0,sizeof(v)); v.i=stack[--sp].i; jint idx=stack[--sp].i; jshortArray arr=(jshortArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, "array null"); VM_HANDLE_PENDING_OR_RETURN(); continue; } if (aide_vm_shadow_store(env, shadow_arrays, 16, (jarray)arr, 'S', idx, v) != VM_STATE_OK) { VM_HANDLE_PENDING_OR_RETURN(); continue; } break; }
                        case VM_OP_ARRAYLENGTH: { if (sp < 1) return VM_STATE_EXCEPTION; jarray arr=(jarray)stack[sp - 1].l; if (arr==NULL) { throw_npe(env, "array null"); VM_HANDLE_PENDING_OR_RETURN(); continue; } jint len=0; if (aide_vm_shadow_length(env, shadow_arrays, 16, arr, &len) != VM_STATE_OK) { VM_HANDLE_PENDING_OR_RETURN(); continue; } stack[sp - 1].i=len; break; }
                        case VM_OP_NEWARRAY: {
                            if (sp < 1) return VM_STATE_EXCEPTION;
                            uint8_t atype = *pc++;
                            jint n = stack[--sp].i;
                            if (sp >= stack_cap) return VM_STATE_EXCEPTION;
                            jobject arr = NULL;
                            switch (atype) {
                                case 4: arr = (jobject)(*env)->NewBooleanArray(env, n); break;
                                case 5: arr = (jobject)(*env)->NewCharArray(env, n); break;
                                case 6: arr = (jobject)(*env)->NewFloatArray(env, n); break;
                                case 7: arr = (jobject)(*env)->NewDoubleArray(env, n); break;
                                case 8: arr = (jobject)(*env)->NewByteArray(env, n); break;
                                case 9: arr = (jobject)(*env)->NewShortArray(env, n); break;
                                case 10: arr = (jobject)(*env)->NewIntArray(env, n); break;
                                case 11: arr = (jobject)(*env)->NewLongArray(env, n); break;
                                default: return VM_STATE_EXCEPTION;
                            }
                            if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }
                            stack[sp++].l = arr;
                            break;
                        }
                        case VM_OP_LDC_STRING: {
                            uint32_t site = (uint32_t)(op_pc - bc);
                            uint8_t sl = *pc++;
                            uint8_t sk = *pc++;
                            if (sl > 240 || sp >= stack_cap) return VM_STATE_EXCEPTION;
                            char sv[241];
                            for (uint8_t si = 0; si < sl; si++) {
                                uint8_t eb = *pc++;
                                uint8_t mk = aide_vm_lit_mask(sk, (uint32_t)si, (uint32_t)method_variant_id, site, (uint32_t)sl, VM_OP_LDC_STRING);
                                sv[si] = (char)aide_vm_lit_xor8(eb, mk, site ^ ((uint32_t)sl << 8) ^ (uint32_t)si);
                            }
                            sv[sl] = 0;
                            jstring js = (*env)->NewStringUTF(env, sv);
                            memset(sv, 0, sizeof(sv));
                            if (js == NULL || (*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }
                            stack[sp++].l = (jobject)js;
                            break;
                        }
                        case VM_OP_LDC_CLASS: {
                            uint32_t site = (uint32_t)(op_pc - bc);
                            uint8_t tl = *pc++;
                            uint8_t tk = *pc++;
                            if (tl == 0 || tl > 240 || sp >= stack_cap) return VM_STATE_EXCEPTION;
                            char tn[256];
                            for (uint8_t ti = 0; ti < tl; ti++) {
                                uint8_t eb = *pc++;
                                uint8_t mk = aide_vm_lit_mask(tk, (uint32_t)ti, (uint32_t)method_variant_id, site, (uint32_t)tl, VM_OP_LDC_CLASS);
                                tn[ti] = (char)aide_vm_lit_xor8(eb, mk, site ^ ((uint32_t)tl << 8) ^ (uint32_t)ti);
                            }
                            tn[tl] = 0;
                            jclass tc = vm_resolve_class_literal(env, tn);
                            if (tc == NULL || (*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }
                            stack[sp++].l = tc;
                            break;
                        }
                        case VM_OP_NEW: {
                            uint32_t site = (uint32_t)(op_pc - bc);
                            uint8_t tl = *pc++;
                            uint8_t tk = *pc++;
                            if (tl == 0 || tl > 240) return VM_STATE_EXCEPTION;
                            char tn[256];
                            for (uint8_t ti = 0; ti < tl; ti++) {
                                uint8_t eb = *pc++;
                                uint8_t mk = aide_vm_lit_mask(tk, (uint32_t)ti, (uint32_t)method_variant_id, site, (uint32_t)tl, VM_OP_NEW);
                                tn[ti] = (char)aide_vm_lit_xor8(eb, mk, site ^ ((uint32_t)tl << 8) ^ (uint32_t)ti);
                            }
                            tn[tl] = 0;
                            jclass tc = (*env)->FindClass(env, tn);
                            if (tc == NULL || (*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }
                            if (sp >= stack_cap) { (*env)->DeleteLocalRef(env, tc); return VM_STATE_EXCEPTION; }
                            jobject o = (*env)->AllocObject(env, tc);
                            (*env)->DeleteLocalRef(env, tc);
                            if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }
                            stack[sp++].l = o;
                            break;
                        }
                        case VM_OP_ANEWARRAY: {
                            if (sp < 1) return VM_STATE_EXCEPTION;
                            uint32_t site = (uint32_t)(op_pc - bc);
                            uint8_t tl = *pc++;
                            uint8_t tk = *pc++;
                            if (tl == 0 || tl > 240) return VM_STATE_EXCEPTION;
                            char tn[256];
                            for (uint8_t ti = 0; ti < tl; ti++) {
                                uint8_t eb = *pc++;
                                uint8_t mk = aide_vm_lit_mask(tk, (uint32_t)ti, (uint32_t)method_variant_id, site, (uint32_t)tl, VM_OP_ANEWARRAY);
                                tn[ti] = (char)aide_vm_lit_xor8(eb, mk, site ^ ((uint32_t)tl << 8) ^ (uint32_t)ti);
                            }
                            tn[tl] = 0;
                            jclass tc = (*env)->FindClass(env, tn);
                            if (tc == NULL || (*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }
                            jint n = stack[--sp].i;
                            if (sp >= stack_cap) { (*env)->DeleteLocalRef(env, tc); return VM_STATE_EXCEPTION; }
                            jobjectArray arr = (*env)->NewObjectArray(env, n, tc, NULL);
                            (*env)->DeleteLocalRef(env, tc);
                            if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }
                            stack[sp++].l = (jobject)arr;
                            break;
                        }
                        case VM_OP_MULTIANEWARRAY: {
                            uint32_t site = (uint32_t)(op_pc - bc);
                            uint8_t tl = *pc++;
                            uint8_t tk = *pc++;
                            if (tl == 0 || tl > 240) return VM_STATE_EXCEPTION;
                            char tn[256];
                            for (uint8_t ti = 0; ti < tl; ti++) {
                                uint8_t eb = *pc++;
                                uint8_t mk = aide_vm_lit_mask(tk, (uint32_t)ti, (uint32_t)method_variant_id, site, (uint32_t)tl, VM_OP_MULTIANEWARRAY);
                                tn[ti] = (char)aide_vm_lit_xor8(eb, mk, site ^ ((uint32_t)tl << 8) ^ (uint32_t)ti);
                            }
                            tn[tl] = 0;
                            uint8_t dims = *pc++;
                            if (dims == 0 || dims > 16 || sp < (int)dims || sp >= stack_cap) return VM_STATE_EXCEPTION;
                            jint ds[16];
                            for (int di = (int)dims - 1; di >= 0; di--) ds[di] = stack[--sp].i;
                            jobject arr = vm_new_multi_array(env, tn, ds, 0, (int)dims);
                            if (arr == NULL || (*env)->ExceptionCheck(env)) { memset(ds, 0, sizeof(ds)); VM_HANDLE_PENDING_OR_RETURN(); continue; }
                            stack[sp++].l = arr;
                            memset(ds, 0, sizeof(ds));
                            break;
                        }
                        case VM_OP_CHECKCAST: {
                            if (sp < 1) return VM_STATE_EXCEPTION;
                            uint32_t site = (uint32_t)(op_pc - bc);
                            uint8_t tl = *pc++;
                            uint8_t tk = *pc++;
                            if (tl == 0 || tl > 240) return VM_STATE_EXCEPTION;
                            char tn[256];
                            for (uint8_t ti = 0; ti < tl; ti++) {
                                uint8_t eb = *pc++;
                                uint8_t mk = aide_vm_lit_mask(tk, (uint32_t)ti, (uint32_t)method_variant_id, site, (uint32_t)tl, VM_OP_CHECKCAST);
                                tn[ti] = (char)aide_vm_lit_xor8(eb, mk, site ^ ((uint32_t)tl << 8) ^ (uint32_t)ti);
                            }
                            tn[tl] = 0;
                            jclass tc = (*env)->FindClass(env, tn);
                            if (tc == NULL || (*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }
                            jobject o = stack[sp - 1].l;
                            if (o != NULL && !(*env)->IsInstanceOf(env, o, tc)) {
                                (*env)->DeleteLocalRef(env, tc);
                                jclass cc = (*env)->FindClass(env, "java/lang/ClassCastException");
                                if (cc != NULL) (*env)->ThrowNew(env, cc, tn);
                                if (cc != NULL) (*env)->DeleteLocalRef(env, cc);
                                VM_HANDLE_PENDING_OR_RETURN();
                                continue;
                            }
                            (*env)->DeleteLocalRef(env, tc);
                            if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }
                            break;
                        }
                        case VM_OP_INSTANCEOF: {
                            if (sp < 1) return VM_STATE_EXCEPTION;
                            uint32_t site = (uint32_t)(op_pc - bc);
                            uint8_t tl = *pc++;
                            uint8_t tk = *pc++;
                            if (tl == 0 || tl > 240) return VM_STATE_EXCEPTION;
                            char tn[256];
                            for (uint8_t ti = 0; ti < tl; ti++) {
                                uint8_t eb = *pc++;
                                uint8_t mk = aide_vm_lit_mask(tk, (uint32_t)ti, (uint32_t)method_variant_id, site, (uint32_t)tl, VM_OP_INSTANCEOF);
                                tn[ti] = (char)aide_vm_lit_xor8(eb, mk, site ^ ((uint32_t)tl << 8) ^ (uint32_t)ti);
                            }
                            tn[tl] = 0;
                            jclass tc = (*env)->FindClass(env, tn);
                            if (tc == NULL || (*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }
                            jobject o = stack[sp - 1].l;
                            stack[sp - 1].i = (o != NULL && (*env)->IsInstanceOf(env, o, tc)) ? 1 : 0;
                            (*env)->DeleteLocalRef(env, tc);
                            if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }
                            break;
                        }
                        case VM_OP_MONITORENTER: {
                            if (sp < 1) return VM_STATE_EXCEPTION;
                            jobject o = stack[--sp].l;
                            if (o == NULL) { throw_npe(env, "monitorenter null"); VM_HANDLE_PENDING_OR_RETURN(); continue; }
                            if ((*env)->MonitorEnter(env, o) != JNI_OK || (*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }
                            break;
                        }
                        case VM_OP_MONITOREXIT: {
                            if (sp < 1) return VM_STATE_EXCEPTION;
                            jobject o = stack[--sp].l;
                            if (o == NULL) { throw_npe(env, "monitorexit null"); VM_HANDLE_PENDING_OR_RETURN(); continue; }
                            if ((*env)->MonitorExit(env, o) != JNI_OK || (*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }
                            break;
                        }

                        case VM_OP_INVOKEVIRTUAL:
                        case VM_OP_INVOKESPECIAL:
                        case VM_OP_INVOKESTATIC:
                        case VM_OP_INVOKEINTERFACE: {
                            const uint8_t *call_pc = pc - 1;
                            uint16_t mid = vm_read_u16(pc); pc += 2;
                            aide_vm_shadow_sync_all(env, shadow_arrays, 16);
                            if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }
                            if (vm_call_method(env, thiz, method_refs, method_ref_count, mid, stack, &sp, stack_cap) != VM_STATE_OK) {
                                int handled = vm_handle_pending_exception(env, bc, ex_table, ex_table_count, ex_types, ex_type_count, (uint32_t)(call_pc - bc), stack, &sp, &pc);
                                if (handled <= 0) return VM_STATE_EXCEPTION;
                            }
                            break;
                        }

                        case VM_OP_CALL_NATIVE: {
                            uint16_t bid = vm_read_u16(pc); pc += 2;
                            if ((int)bid >= bridge_count) {
                                log_debug("[VM] bridge id out of range: %u\n", (unsigned)bid);
                                return VM_STATE_EXCEPTION;
                            }
                            aide_vm_shadow_sync_all(env, shadow_arrays, 16);
                            if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }
                            bridges[bid](env, thiz, locals, stack, &sp, local_count, stack_cap, &vm_state);
                            if (vm_state != VM_STATE_OK) {
                                uint32_t cur_pc = (uint32_t)(pc - bc) - 3;
                                int handled = 0;
                                jthrowable ex_obj = (*env)->ExceptionOccurred(env);
                                if (ex_obj != NULL) {
                                    (*env)->ExceptionClear(env);
                                    for (int exi = 0; exi < ex_table_count; exi++) {
                                        if (cur_pc >= ex_table[exi].start_pc && cur_pc < ex_table[exi].end_pc) {
                                            if (ex_table[exi].catch_type_idx == 0xFFFFu) {
                                                sp = 0;
                                                stack[sp++].l = (jobject)ex_obj;
                                                pc = bc + ex_table[exi].handler_pc;
                                                vm_state = VM_STATE_OK;
                                                handled = 1;
                                                break;
                                            } else {
                                                uint16_t tidx = ex_table[exi].catch_type_idx;
                                                if ((int)tidx < ex_type_count) {
                                                    jclass ex_cls = (*env)->FindClass(env, ex_types[tidx]);
                                                    if (ex_cls == NULL || (*env)->ExceptionCheck(env)) {
                                                        (*env)->ExceptionClear(env);
                                                        continue;
                                                    }
                                                    if ((*env)->IsInstanceOf(env, ex_obj, ex_cls)) {
                                                        sp = 0;
                                                        stack[sp++].l = (jobject)ex_obj;
                                                        pc = bc + ex_table[exi].handler_pc;
                                                        vm_state = VM_STATE_OK;
                                                        handled = 1;
                                                        (*env)->DeleteLocalRef(env, ex_cls);
                                                        break;
                                                    }
                                                    (*env)->DeleteLocalRef(env, ex_cls);
                                                }
                                            }
                                        }
                                    }
                                    if (!handled) {
                                        (*env)->Throw(env, ex_obj);
                                    }
                                }
                                if (!handled) return vm_state;
                            }
                            break;
                        }

                        case VM_OP_ATHROW: {
                            if (sp < 1) return VM_STATE_EXCEPTION;
                            jobject _exo = stack[--sp].l;
                            if (_exo == NULL) {
                                throw_npe(env, "athrow null");
                                _exo = (jobject)(*env)->ExceptionOccurred(env);
                                if (_exo == NULL) return VM_STATE_EXCEPTION;
                                (*env)->ExceptionClear(env);
                            }
                            (*env)->Throw(env, (jthrowable)_exo);
                            uint32_t cur_pc = (uint32_t)(pc - bc) - 1;
                            int handled = 0;
                            for (int exi = 0; exi < ex_table_count; exi++) {
                                if (cur_pc >= ex_table[exi].start_pc && cur_pc < ex_table[exi].end_pc) {
                                    if (ex_table[exi].catch_type_idx == 0xFFFFu) {
                                        (*env)->ExceptionClear(env);
                                        sp = 0;
                                        stack[sp++].l = _exo;
                                        pc = bc + ex_table[exi].handler_pc;
                                        handled = 1;
                                        break;
                                    } else {
                                        uint16_t tidx = ex_table[exi].catch_type_idx;
                                        if ((int)tidx < ex_type_count) {
                                            jclass ex_cls = (*env)->FindClass(env, ex_types[tidx]);
                                            if (ex_cls == NULL || (*env)->ExceptionCheck(env)) {
                                                (*env)->ExceptionClear(env);
                                                continue;
                                            }
                                            if ((*env)->IsInstanceOf(env, _exo, ex_cls)) {
                                                (*env)->ExceptionClear(env);
                                                sp = 0;
                                                stack[sp++].l = _exo;
                                                pc = bc + ex_table[exi].handler_pc;
                                                handled = 1;
                                                (*env)->DeleteLocalRef(env, ex_cls);
                                                break;
                                            }
                                            (*env)->DeleteLocalRef(env, ex_cls);
                                        }
                                    }
                                }
                            }
                            if (!handled) return VM_STATE_EXCEPTION;
                            break;
                        }

                        case VM_OP_EXCEPTION_ENTER: break;

                        case VM_OP_RETURN:  VM_RETURN_OK();
                        case VM_OP_IRETURN: { if (sp < 1) return VM_STATE_EXCEPTION; out_ret->i = stack[--sp].i; VM_RETURN_OK(); }
                        case VM_OP_LRETURN: { if (sp < 1) return VM_STATE_EXCEPTION; out_ret->j = stack[--sp].j; VM_RETURN_OK(); }
                        case VM_OP_FRETURN: { if (sp < 1) return VM_STATE_EXCEPTION; out_ret->f = stack[--sp].f; VM_RETURN_OK(); }
                        case VM_OP_DRETURN: { if (sp < 1) return VM_STATE_EXCEPTION; out_ret->d = stack[--sp].d; VM_RETURN_OK(); }
                        case VM_OP_ARETURN: { if (sp < 1) return VM_STATE_EXCEPTION; out_ret->l = stack[--sp].l; VM_RETURN_OK(); }

                        default:
                            log_debug("[VM] unknown opcode 0x%02X at offset %ld\n",
                                      (unsigned)op, (long)(pc - bc - 1));
                            return VM_STATE_EXCEPTION;
                    }
                }
#undef VM_HANDLE_PENDING_OR_RETURN
#undef VM_RETURN_EXCEPTION
#undef VM_RETURN_OK
            }
