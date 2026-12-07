package dev.aide.vm;

import java.util.List;

public final class VmDispatcherSourceEmitter {
    private static final String RUNTIME_BODY_PART2 = "                        case VM_OP_I2C: { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].i = (jint)(jchar)stack[sp-1].i; break; }\n                        case VM_OP_I2S: { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].i = (jint)(jshort)stack[sp-1].i; break; }\n\n                        case VM_OP_GOTO: {\n                            uint16_t t = vm_read_u16(pc);\n                            pc = bc + t;\n                            break;\n                        }\n                        case VM_OP_IFEQ: { if (sp < 1) return VM_STATE_EXCEPTION; jint v=stack[--sp].i; uint16_t t=vm_read_u16(pc); pc+=2; if (v == 0) pc = bc + t; break; }\n                        case VM_OP_IFNE: { if (sp < 1) return VM_STATE_EXCEPTION; jint v=stack[--sp].i; uint16_t t=vm_read_u16(pc); pc+=2; if (v != 0) pc = bc + t; break; }\n                        case VM_OP_IFLT: { if (sp < 1) return VM_STATE_EXCEPTION; jint v=stack[--sp].i; uint16_t t=vm_read_u16(pc); pc+=2; if (v <  0) pc = bc + t; break; }\n                        case VM_OP_IFGE: { if (sp < 1) return VM_STATE_EXCEPTION; jint v=stack[--sp].i; uint16_t t=vm_read_u16(pc); pc+=2; if (v >= 0) pc = bc + t; break; }\n                        case VM_OP_IFGT: { if (sp < 1) return VM_STATE_EXCEPTION; jint v=stack[--sp].i; uint16_t t=vm_read_u16(pc); pc+=2; if (v >  0) pc = bc + t; break; }\n                        case VM_OP_IFLE: { if (sp < 1) return VM_STATE_EXCEPTION; jint v=stack[--sp].i; uint16_t t=vm_read_u16(pc); pc+=2; if (v <= 0) pc = bc + t; break; }\n                        case VM_OP_IF_ICMPEQ: { if (sp < 2) return VM_STATE_EXCEPTION; jint b=stack[--sp].i,a=stack[--sp].i; uint16_t t=vm_read_u16(pc); pc+=2; if (a == b) pc = bc + t; break; }\n                        case VM_OP_IF_ICMPNE: { if (sp < 2) return VM_STATE_EXCEPTION; jint b=stack[--sp].i,a=stack[--sp].i; uint16_t t=vm_read_u16(pc); pc+=2; if (a != b) pc = bc + t; break; }\n                        case VM_OP_IF_ICMPLT: { if (sp < 2) return VM_STATE_EXCEPTION; jint b=stack[--sp].i,a=stack[--sp].i; uint16_t t=vm_read_u16(pc); pc+=2; if (a <  b) pc = bc + t; break; }\n                        case VM_OP_IF_ICMPGE: { if (sp < 2) return VM_STATE_EXCEPTION; jint b=stack[--sp].i,a=stack[--sp].i; uint16_t t=vm_read_u16(pc); pc+=2; if (a >= b) pc = bc + t; break; }\n                        case VM_OP_IF_ICMPGT: { if (sp < 2) return VM_STATE_EXCEPTION; jint b=stack[--sp].i,a=stack[--sp].i; uint16_t t=vm_read_u16(pc); pc+=2; if (a >  b) pc = bc + t; break; }\n                        case VM_OP_IF_ICMPLE: { if (sp < 2) return VM_STATE_EXCEPTION; jint b=stack[--sp].i,a=stack[--sp].i; uint16_t t=vm_read_u16(pc); pc+=2; if (a <= b) pc = bc + t; break; }\n                        case VM_OP_IF_ACMPEQ: {\n                            if (sp < 2) return VM_STATE_EXCEPTION;\n                            jobject b=stack[--sp].l,a=stack[--sp].l; uint16_t t=vm_read_u16(pc); pc+=2;\n                            if ((*env)->IsSameObject(env, a, b)) pc = bc + t;\n                            break;\n                        }\n                        case VM_OP_IF_ACMPNE: {\n                            if (sp < 2) return VM_STATE_EXCEPTION;\n                            jobject b=stack[--sp].l,a=stack[--sp].l; uint16_t t=vm_read_u16(pc); pc+=2;\n                            if (!(*env)->IsSameObject(env, a, b)) pc = bc + t;\n                            break;\n                        }\n                        case VM_OP_IFNULL:    { if (sp < 1) return VM_STATE_EXCEPTION; jobject v=stack[--sp].l; uint16_t t=vm_read_u16(pc); pc+=2; if (v == NULL) pc = bc + t; break; }\n                        case VM_OP_IFNONNULL: { if (sp < 1) return VM_STATE_EXCEPTION; jobject v=stack[--sp].l; uint16_t t=vm_read_u16(pc); pc+=2; if (v != NULL) pc = bc + t; break; }\n\n                        case VM_OP_TABLESWITCH: {\n                            if (sp < 1) return VM_STATE_EXCEPTION;\n                            jint key = stack[--sp].i;\n                            uint16_t tableId = vm_read_u16(pc); pc += 2;\n                            const uint8_t *tp = bc + tableId;\n                            uint16_t deflt = vm_read_u16(tp); tp += 2;\n                            int32_t low  = vm_read_i32(tp); tp += 4;\n                            int32_t high = vm_read_i32(tp); tp += 4;\n                            if (key < low || key > high) pc = bc + deflt;\n                            else pc = bc + vm_read_u16(tp + (key - low) * 2);\n                            break;\n                        }\n                        case VM_OP_LOOKUPSWITCH: {\n                            if (sp < 1) return VM_STATE_EXCEPTION;\n                            jint key = stack[--sp].i;\n                            uint16_t tableId = vm_read_u16(pc); pc += 2;\n                            const uint8_t *tp = bc + tableId;\n                            uint16_t deflt = vm_read_u16(tp); tp += 2;\n                            uint16_t count = vm_read_u16(tp); tp += 2;\n                            uint16_t target = deflt;\n                            for (uint16_t i = 0; i < count; i++) {\n                                int32_t k = vm_read_i32(tp); tp += 4;\n                                uint16_t t = vm_read_u16(tp); tp += 2;\n                                if (k == key) { target = t; break; }\n                            }\n                            pc = bc + target;\n                            break;\n                        }\n\n                        case VM_OP_GETSTATIC_I: {\n                            uint16_t fid=vm_read_u16(pc); pc+=2;\n                            if ((int)fid>=static_field_count || sp>=stack_cap) return VM_STATE_EXCEPTION;\n                            vmp_static_field_ref *fr=&static_fields[fid];\n                            switch (fr->desc[0]) {\n                                case 'Z': stack[sp++].i=(jint)(*env)->GetStaticBooleanField(env, fr->cls, fr->fid); break;\n                                case 'B': stack[sp++].i=(jint)(*env)->GetStaticByteField(env, fr->cls, fr->fid); break;\n                                case 'C': stack[sp++].i=(jint)(*env)->GetStaticCharField(env, fr->cls, fr->fid); break;\n                                case 'S': stack[sp++].i=(jint)(*env)->GetStaticShortField(env, fr->cls, fr->fid); break;\n                                default:  stack[sp++].i=(*env)->GetStaticIntField(env, fr->cls, fr->fid); break;\n                            }\n                            if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }\n                            break;\n                        }\n                        case VM_OP_PUTSTATIC_I: {\n                            uint16_t fid=vm_read_u16(pc); pc+=2;\n                            if ((int)fid>=static_field_count || sp<1) return VM_STATE_EXCEPTION;\n                            vmp_static_field_ref *fr=&static_fields[fid];\n                            jint v=stack[--sp].i;\n                            switch (fr->desc[0]) {\n                                case 'Z': (*env)->SetStaticBooleanField(env, fr->cls, fr->fid, (v != 0 ? JNI_TRUE : JNI_FALSE)); break;\n                                case 'B': (*env)->SetStaticByteField(env, fr->cls, fr->fid, (jbyte)v); break;\n                                case 'C': (*env)->SetStaticCharField(env, fr->cls, fr->fid, (jchar)v); break;\n                                case 'S': (*env)->SetStaticShortField(env, fr->cls, fr->fid, (jshort)v); break;\n                                default:  (*env)->SetStaticIntField(env, fr->cls, fr->fid, v); break;\n                            }\n                            if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }\n                            break;\n                        }\n                        case VM_OP_GETSTATIC_L: { uint16_t fid=vm_read_u16(pc); pc+=2; if ((int)fid>=static_field_count || sp>=stack_cap) return VM_STATE_EXCEPTION; stack[sp++].j=(*env)->GetStaticLongField(env, static_fields[fid].cls, static_fields[fid].fid); if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; } break; }\n                        case VM_OP_PUTSTATIC_L: { uint16_t fid=vm_read_u16(pc); pc+=2; if ((int)fid>=static_field_count || sp<1) return VM_STATE_EXCEPTION; (*env)->SetStaticLongField(env, static_fields[fid].cls, static_fields[fid].fid, stack[--sp].j); if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; } break; }\n                        case VM_OP_GETSTATIC_F: { uint16_t fid=vm_read_u16(pc); pc+=2; if ((int)fid>=static_field_count || sp>=stack_cap) return VM_STATE_EXCEPTION; stack[sp++].f=(*env)->GetStaticFloatField(env, static_fields[fid].cls, static_fields[fid].fid); if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; } break; }\n                        case VM_OP_PUTSTATIC_F: { uint16_t fid=vm_read_u16(pc); pc+=2; if ((int)fid>=static_field_count || sp<1) return VM_STATE_EXCEPTION; (*env)->SetStaticFloatField(env, static_fields[fid].cls, static_fields[fid].fid, stack[--sp].f); if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; } break; }\n                        case VM_OP_GETSTATIC_D: { uint16_t fid=vm_read_u16(pc); pc+=2; if ((int)fid>=static_field_count || sp>=stack_cap) return VM_STATE_EXCEPTION; stack[sp++].d=(*env)->GetStaticDoubleField(env, static_fields[fid].cls, static_fields[fid].fid); if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; } break; }\n                        case VM_OP_PUTSTATIC_D: { uint16_t fid=vm_read_u16(pc); pc+=2; if ((int)fid>=static_field_count || sp<1) return VM_STATE_EXCEPTION; (*env)->SetStaticDoubleField(env, static_fields[fid].cls, static_fields[fid].fid, stack[--sp].d); if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; } break; }\n                        case VM_OP_GETSTATIC_A: { uint16_t fid=vm_read_u16(pc); pc+=2; if ((int)fid>=static_field_count || sp>=stack_cap) return VM_STATE_EXCEPTION; stack[sp++].l=(*env)->GetStaticObjectField(env, static_fields[fid].cls, static_fields[fid].fid); if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; } break; }\n                        case VM_OP_PUTSTATIC_A: { uint16_t fid=vm_read_u16(pc); pc+=2; if ((int)fid>=static_field_count || sp<1) return VM_STATE_EXCEPTION; aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; } (*env)->SetStaticObjectField(env, static_fields[fid].cls, static_fields[fid].fid, stack[--sp].l); if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; } break; }\n                        case VM_OP_GETFIELD: {\n                            uint16_t fid=vm_read_u16(pc); pc+=2;\n                            if ((int)fid>=instance_field_count || sp<1 || sp>=stack_cap) return VM_STATE_EXCEPTION;\n                            vmp_static_field_ref *fr=&instance_fields[fid];\n                            jobject o=stack[--sp].l;\n                            if (o==NULL) { throw_npe(env, \"field null\"); VM_HANDLE_PENDING_OR_RETURN(); continue; }\n                            switch (fr->desc[0]) {\n                                case 'Z': stack[sp++].i=(*env)->GetBooleanField(env,o,fr->fid); break;\n                                case 'B': stack[sp++].i=(*env)->GetByteField(env,o,fr->fid); break;\n                                case 'C': stack[sp++].i=(*env)->GetCharField(env,o,fr->fid); break;\n                                case 'S': stack[sp++].i=(*env)->GetShortField(env,o,fr->fid); break;\n                                case 'I': stack[sp++].i=(*env)->GetIntField(env,o,fr->fid); break;\n                                case 'J': stack[sp++].j=(*env)->GetLongField(env,o,fr->fid); break;\n                                case 'F': stack[sp++].f=(*env)->GetFloatField(env,o,fr->fid); break;\n                                case 'D': stack[sp++].d=(*env)->GetDoubleField(env,o,fr->fid); break;\n                                case 'L': case '[': stack[sp++].l=(*env)->GetObjectField(env,o,fr->fid); break;\n                                default: return VM_STATE_EXCEPTION;\n                            }\n                            if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }\n                            break;\n                        }\n                        case VM_OP_PUTFIELD: {\n                            uint16_t fid=vm_read_u16(pc); pc+=2;\n                            if ((int)fid>=instance_field_count || sp<2) return VM_STATE_EXCEPTION;\n                            vmp_static_field_ref *fr=&instance_fields[fid];\n                            StackValue v=stack[--sp];\n                            jobject o=stack[--sp].l;\n                            if (o==NULL) { throw_npe(env, \"field null\"); VM_HANDLE_PENDING_OR_RETURN(); continue; }\n                            if (fr->desc[0]=='L' || fr->desc[0]=='[') {\n                                aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16);\n                                if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }\n                            }\n                            switch (fr->desc[0]) {\n                                case 'Z': (*env)->SetBooleanField(env,o,fr->fid,(v.i != 0 ? JNI_TRUE : JNI_FALSE)); break;\n                                case 'B': (*env)->SetByteField(env,o,fr->fid,(jbyte)v.i); break;\n                                case 'C': (*env)->SetCharField(env,o,fr->fid,(jchar)v.i); break;\n                                case 'S': (*env)->SetShortField(env,o,fr->fid,(jshort)v.i); break;\n                                case 'I': (*env)->SetIntField(env,o,fr->fid,v.i); break;\n                                case 'J': (*env)->SetLongField(env,o,fr->fid,v.j); break;\n                                case 'F': (*env)->SetFloatField(env,o,fr->fid,v.f); break;\n                                case 'D': (*env)->SetDoubleField(env,o,fr->fid,v.d); break;\n                                case 'L': case '[': (*env)->SetObjectField(env,o,fr->fid,v.l); break;\n                                default: return VM_STATE_EXCEPTION;\n                            }\n                            if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }\n                            break;\n                        }\n                        case VM_OP_IALOAD: { if (sp < 2) return VM_STATE_EXCEPTION; jint idx=stack[--sp].i; jintArray arr=(jintArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, \"array null\"); VM_HANDLE_PENDING_OR_RETURN(); continue; } if (sp>=stack_cap) return VM_STATE_EXCEPTION; StackValue v; memset(&v,0,sizeof(v)); if (aide_vm_shadow_load(env, shadow_arrays, 16, (jarray)arr, 'I', idx, &v) != VM_STATE_OK) { VM_HANDLE_PENDING_OR_RETURN(); continue; } stack[sp++].i=v.i; break; }\n                        case VM_OP_LALOAD: { if (sp < 2) return VM_STATE_EXCEPTION; jint idx=stack[--sp].i; jlongArray arr=(jlongArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, \"array null\"); VM_HANDLE_PENDING_OR_RETURN(); continue; } if (sp>=stack_cap) return VM_STATE_EXCEPTION; StackValue v; memset(&v,0,sizeof(v)); if (aide_vm_shadow_load(env, shadow_arrays, 16, (jarray)arr, 'J', idx, &v) != VM_STATE_OK) { VM_HANDLE_PENDING_OR_RETURN(); continue; } stack[sp++].j=v.j; break; }\n                        case VM_OP_FALOAD: { if (sp < 2) return VM_STATE_EXCEPTION; jint idx=stack[--sp].i; jfloatArray arr=(jfloatArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, \"array null\"); VM_HANDLE_PENDING_OR_RETURN(); continue; } if (sp>=stack_cap) return VM_STATE_EXCEPTION; StackValue v; memset(&v,0,sizeof(v)); if (aide_vm_shadow_load(env, shadow_arrays, 16, (jarray)arr, 'F', idx, &v) != VM_STATE_OK) { VM_HANDLE_PENDING_OR_RETURN(); continue; } stack[sp++].f=v.f; break; }\n                        case VM_OP_DALOAD: { if (sp < 2) return VM_STATE_EXCEPTION; jint idx=stack[--sp].i; jdoubleArray arr=(jdoubleArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, \"array null\"); VM_HANDLE_PENDING_OR_RETURN(); continue; } if (sp>=stack_cap) return VM_STATE_EXCEPTION; StackValue v; memset(&v,0,sizeof(v)); if (aide_vm_shadow_load(env, shadow_arrays, 16, (jarray)arr, 'D', idx, &v) != VM_STATE_OK) { VM_HANDLE_PENDING_OR_RETURN(); continue; } stack[sp++].d=v.d; break; }\n                        case VM_OP_AALOAD: { if (sp < 2) return VM_STATE_EXCEPTION; jint idx=stack[--sp].i; jobjectArray arr=(jobjectArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, \"array null\"); VM_HANDLE_PENDING_OR_RETURN(); continue; } if (sp>=stack_cap) return VM_STATE_EXCEPTION; jobject v=(*env)->GetObjectArrayElement(env, arr, idx); if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; } stack[sp++].l=v; break; }\n                        case VM_OP_BALOAD: { if (sp < 2) return VM_STATE_EXCEPTION; jint idx=stack[--sp].i; jbyteArray arr=(jbyteArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, \"array null\"); VM_HANDLE_PENDING_OR_RETURN(); continue; } if (sp>=stack_cap) return VM_STATE_EXCEPTION; StackValue v; memset(&v,0,sizeof(v)); uint8_t tag=aide_is_boolean_array(env,(jarray)arr)?'Z':'B'; if (aide_vm_shadow_load(env, shadow_arrays, 16, (jarray)arr, tag, idx, &v) != VM_STATE_OK) { VM_HANDLE_PENDING_OR_RETURN(); continue; } stack[sp++].i=v.i; break; }\n                        case VM_OP_CALOAD: { if (sp < 2) return VM_STATE_EXCEPTION; jint idx=stack[--sp].i; jcharArray arr=(jcharArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, \"array null\"); VM_HANDLE_PENDING_OR_RETURN(); continue; } if (sp>=stack_cap) return VM_STATE_EXCEPTION; StackValue v; memset(&v,0,sizeof(v)); if (aide_vm_shadow_load(env, shadow_arrays, 16, (jarray)arr, 'C', idx, &v) != VM_STATE_OK) { VM_HANDLE_PENDING_OR_RETURN(); continue; } stack[sp++].i=v.i; break; }\n                        case VM_OP_SALOAD: { if (sp < 2) return VM_STATE_EXCEPTION; jint idx=stack[--sp].i; jshortArray arr=(jshortArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, \"array null\"); VM_HANDLE_PENDING_OR_RETURN(); continue; } if (sp>=stack_cap) return VM_STATE_EXCEPTION; StackValue v; memset(&v,0,sizeof(v)); if (aide_vm_shadow_load(env, shadow_arrays, 16, (jarray)arr, 'S', idx, &v) != VM_STATE_OK) { VM_HANDLE_PENDING_OR_RETURN(); continue; } stack[sp++].i=v.i; break; }\n                        case VM_OP_IASTORE: { if (sp < 3) return VM_STATE_EXCEPTION; StackValue v; memset(&v,0,sizeof(v)); v.i=stack[--sp].i; jint idx=stack[--sp].i; jintArray arr=(jintArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, \"array null\"); VM_HANDLE_PENDING_OR_RETURN(); continue; } if (aide_vm_shadow_store(env, shadow_arrays, 16, (jarray)arr, 'I', idx, v) != VM_STATE_OK) { VM_HANDLE_PENDING_OR_RETURN(); continue; } break; }\n                        case VM_OP_LASTORE: { if (sp < 3) return VM_STATE_EXCEPTION; StackValue v; memset(&v,0,sizeof(v)); v.j=stack[--sp].j; jint idx=stack[--sp].i; jlongArray arr=(jlongArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, \"array null\"); VM_HANDLE_PENDING_OR_RETURN(); continue; } if (aide_vm_shadow_store(env, shadow_arrays, 16, (jarray)arr, 'J', idx, v) != VM_STATE_OK) { VM_HANDLE_PENDING_OR_RETURN(); continue; } break; }\n                        case VM_OP_FASTORE: { if (sp < 3) return VM_STATE_EXCEPTION; StackValue v; memset(&v,0,sizeof(v)); v.f=stack[--sp].f; jint idx=stack[--sp].i; jfloatArray arr=(jfloatArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, \"array null\"); VM_HANDLE_PENDING_OR_RETURN(); continue; } if (aide_vm_shadow_store(env, shadow_arrays, 16, (jarray)arr, 'F', idx, v) != VM_STATE_OK) { VM_HANDLE_PENDING_OR_RETURN(); continue; } break; }\n                        case VM_OP_DASTORE: { if (sp < 3) return VM_STATE_EXCEPTION; StackValue v; memset(&v,0,sizeof(v)); v.d=stack[--sp].d; jint idx=stack[--sp].i; jdoubleArray arr=(jdoubleArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, \"array null\"); VM_HANDLE_PENDING_OR_RETURN(); continue; } if (aide_vm_shadow_store(env, shadow_arrays, 16, (jarray)arr, 'D', idx, v) != VM_STATE_OK) { VM_HANDLE_PENDING_OR_RETURN(); continue; } break; }\n                        case VM_OP_AASTORE: { if (sp < 3) return VM_STATE_EXCEPTION; jobject v=stack[--sp].l; jint idx=stack[--sp].i; jobjectArray arr=(jobjectArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, \"array null\"); VM_HANDLE_PENDING_OR_RETURN(); continue; } aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; } (*env)->SetObjectArrayElement(env, arr, idx, v); if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; } break; }\n                        case VM_OP_BASTORE: { if (sp < 3) return VM_STATE_EXCEPTION; StackValue v; memset(&v,0,sizeof(v)); v.i=stack[--sp].i; jint idx=stack[--sp].i; jbyteArray arr=(jbyteArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, \"array null\"); VM_HANDLE_PENDING_OR_RETURN(); continue; } uint8_t tag=aide_is_boolean_array(env,(jarray)arr)?'Z':'B'; if (aide_vm_shadow_store(env, shadow_arrays, 16, (jarray)arr, tag, idx, v) != VM_STATE_OK) { VM_HANDLE_PENDING_OR_RETURN(); continue; } break; }\n                        case VM_OP_CASTORE: { if (sp < 3) return VM_STATE_EXCEPTION; StackValue v; memset(&v,0,sizeof(v)); v.i=stack[--sp].i; jint idx=stack[--sp].i; jcharArray arr=(jcharArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, \"array null\"); VM_HANDLE_PENDING_OR_RETURN(); continue; } if (aide_vm_shadow_store(env, shadow_arrays, 16, (jarray)arr, 'C', idx, v) != VM_STATE_OK) { VM_HANDLE_PENDING_OR_RETURN(); continue; } break; }\n                        case VM_OP_SASTORE: { if (sp < 3) return VM_STATE_EXCEPTION; StackValue v; memset(&v,0,sizeof(v)); v.i=stack[--sp].i; jint idx=stack[--sp].i; jshortArray arr=(jshortArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, \"array null\"); VM_HANDLE_PENDING_OR_RETURN(); continue; } if (aide_vm_shadow_store(env, shadow_arrays, 16, (jarray)arr, 'S', idx, v) != VM_STATE_OK) { VM_HANDLE_PENDING_OR_RETURN(); continue; } break; }\n                        case VM_OP_ARRAYLENGTH: { if (sp < 1) return VM_STATE_EXCEPTION; jarray arr=(jarray)stack[sp - 1].l; if (arr==NULL) { throw_npe(env, \"array null\"); VM_HANDLE_PENDING_OR_RETURN(); continue; } jint len=0; if (aide_vm_shadow_length(env, shadow_arrays, 16, arr, &len) != VM_STATE_OK) { VM_HANDLE_PENDING_OR_RETURN(); continue; } stack[sp - 1].i=len; break; }\n                        case VM_OP_NEWARRAY: {\n                            if (sp < 1) return VM_STATE_EXCEPTION;\n                            uint8_t atype = *pc++;\n                            jint n = stack[--sp].i;\n                            if (sp >= stack_cap) return VM_STATE_EXCEPTION;\n                            jobject arr = NULL;\n                            switch (atype) {\n                                case 4: arr = (jobject)(*env)->NewBooleanArray(env, n); break;\n                                case 5: arr = (jobject)(*env)->NewCharArray(env, n); break;\n                                case 6: arr = (jobject)(*env)->NewFloatArray(env, n); break;\n                                case 7: arr = (jobject)(*env)->NewDoubleArray(env, n); break;\n                                case 8: arr = (jobject)(*env)->NewByteArray(env, n); break;\n                                case 9: arr = (jobject)(*env)->NewShortArray(env, n); break;\n                                case 10: arr = (jobject)(*env)->NewIntArray(env, n); break;\n                                case 11: arr = (jobject)(*env)->NewLongArray(env, n); break;\n                                default: return VM_STATE_EXCEPTION;\n                            }\n                            if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }\n                            stack[sp++].l = arr;\n                            break;\n                        }\n                        case VM_OP_LDC_STRING: {\n                            uint32_t site = (uint32_t)(op_pc - bc);\n                            uint8_t sl = *pc++;\n                            uint8_t sk = *pc++;\n                            if (sl > 240 || sp >= stack_cap) return VM_STATE_EXCEPTION;\n                            char sv[241];\n                            for (uint8_t si = 0; si < sl; si++) {\n                                uint8_t eb = *pc++;\n                                uint8_t mk = aide_vm_lit_mask(sk, (uint32_t)si, (uint32_t)method_variant_id, site, (uint32_t)sl, VM_OP_LDC_STRING);\n                                sv[si] = (char)aide_vm_lit_xor8(eb, mk, site ^ ((uint32_t)sl << 8) ^ (uint32_t)si);\n                            }\n                            sv[sl] = 0;\n                            jstring js = (*env)->NewStringUTF(env, sv);\n                            memset(sv, 0, sizeof(sv));\n                            if (js == NULL || (*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }\n                            stack[sp++].l = (jobject)js;\n                            break;\n                        }\n                        case VM_OP_LDC_CLASS: {\n                            uint32_t site = (uint32_t)(op_pc - bc);\n                            uint8_t tl = *pc++;\n                            uint8_t tk = *pc++;\n                            if (tl == 0 || tl > 240 || sp >= stack_cap) return VM_STATE_EXCEPTION;\n                            char tn[256];\n                            for (uint8_t ti = 0; ti < tl; ti++) {\n                                uint8_t eb = *pc++;\n                                uint8_t mk = aide_vm_lit_mask(tk, (uint32_t)ti, (uint32_t)method_variant_id, site, (uint32_t)tl, VM_OP_LDC_CLASS);\n                                tn[ti] = (char)aide_vm_lit_xor8(eb, mk, site ^ ((uint32_t)tl << 8) ^ (uint32_t)ti);\n                            }\n                            tn[tl] = 0;\n                            jclass tc = vm_resolve_class_literal(env, tn);\n                            if (tc == NULL || (*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }\n                            stack[sp++].l = tc;\n                            break;\n                        }\n                        case VM_OP_NEW: {\n                            uint32_t site = (uint32_t)(op_pc - bc);\n                            uint8_t tl = *pc++;\n                            uint8_t tk = *pc++;\n                            if (tl == 0 || tl > 240) return VM_STATE_EXCEPTION;\n                            char tn[256];\n                            for (uint8_t ti = 0; ti < tl; ti++) {\n                                uint8_t eb = *pc++;\n                                uint8_t mk = aide_vm_lit_mask(tk, (uint32_t)ti, (uint32_t)method_variant_id, site, (uint32_t)tl, VM_OP_NEW);\n                                tn[ti] = (char)aide_vm_lit_xor8(eb, mk, site ^ ((uint32_t)tl << 8) ^ (uint32_t)ti);\n                            }\n                            tn[tl] = 0;\n                            jclass tc = (*env)->FindClass(env, tn);\n                            if (tc == NULL || (*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }\n                            if (sp >= stack_cap) { (*env)->DeleteLocalRef(env, tc); return VM_STATE_EXCEPTION; }\n                            jobject o = (*env)->AllocObject(env, tc);\n                            (*env)->DeleteLocalRef(env, tc);\n                            if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }\n                            stack[sp++].l = o;\n                            break;\n                        }\n                        case VM_OP_ANEWARRAY: {\n                            if (sp < 1) return VM_STATE_EXCEPTION;\n                            uint32_t site = (uint32_t)(op_pc - bc);\n                            uint8_t tl = *pc++;\n                            uint8_t tk = *pc++;\n                            if (tl == 0 || tl > 240) return VM_STATE_EXCEPTION;\n                            char tn[256];\n                            for (uint8_t ti = 0; ti < tl; ti++) {\n                                uint8_t eb = *pc++;\n                                uint8_t mk = aide_vm_lit_mask(tk, (uint32_t)ti, (uint32_t)method_variant_id, site, (uint32_t)tl, VM_OP_ANEWARRAY);\n                                tn[ti] = (char)aide_vm_lit_xor8(eb, mk, site ^ ((uint32_t)tl << 8) ^ (uint32_t)ti);\n                            }\n                            tn[tl] = 0;\n                            jclass tc = (*env)->FindClass(env, tn);\n                            if (tc == NULL || (*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }\n                            jint n = stack[--sp].i;\n                            if (sp >= stack_cap) { (*env)->DeleteLocalRef(env, tc); return VM_STATE_EXCEPTION; }\n                            jobjectArray arr = (*env)->NewObjectArray(env, n, tc, NULL);\n                            (*env)->DeleteLocalRef(env, tc);\n                            if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }\n                            stack[sp++].l = (jobject)arr;\n                            break;\n                        }\n                        case VM_OP_MULTIANEWARRAY: {\n                            uint32_t site = (uint32_t)(op_pc - bc);\n                            uint8_t tl = *pc++;\n                            uint8_t tk = *pc++;\n                            if (tl == 0 || tl > 240) return VM_STATE_EXCEPTION;\n                            char tn[256];\n                            for (uint8_t ti = 0; ti < tl; ti++) {\n                                uint8_t eb = *pc++;\n                                uint8_t mk = aide_vm_lit_mask(tk, (uint32_t)ti, (uint32_t)method_variant_id, site, (uint32_t)tl, VM_OP_MULTIANEWARRAY);\n                                tn[ti] = (char)aide_vm_lit_xor8(eb, mk, site ^ ((uint32_t)tl << 8) ^ (uint32_t)ti);\n                            }\n                            tn[tl] = 0;\n                            uint8_t dims = *pc++;\n                            if (dims == 0 || dims > 16 || sp < (int)dims || sp >= stack_cap) return VM_STATE_EXCEPTION;\n                            jint ds[16];\n                            for (int di = (int)dims - 1; di >= 0; di--) ds[di] = stack[--sp].i;\n                            jobject arr = vm_new_multi_array(env, tn, ds, 0, (int)dims);\n                            if (arr == NULL || (*env)->ExceptionCheck(env)) { memset(ds, 0, sizeof(ds)); VM_HANDLE_PENDING_OR_RETURN(); continue; }\n                            stack[sp++].l = arr;\n                            memset(ds, 0, sizeof(ds));\n                            break;\n                        }\n                        case VM_OP_CHECKCAST: {\n                            if (sp < 1) return VM_STATE_EXCEPTION;\n                            uint32_t site = (uint32_t)(op_pc - bc);\n                            uint8_t tl = *pc++;\n                            uint8_t tk = *pc++;\n                            if (tl == 0 || tl > 240) return VM_STATE_EXCEPTION;\n                            char tn[256];\n                            for (uint8_t ti = 0; ti < tl; ti++) {\n                                uint8_t eb = *pc++;\n                                uint8_t mk = aide_vm_lit_mask(tk, (uint32_t)ti, (uint32_t)method_variant_id, site, (uint32_t)tl, VM_OP_CHECKCAST);\n                                tn[ti] = (char)aide_vm_lit_xor8(eb, mk, site ^ ((uint32_t)tl << 8) ^ (uint32_t)ti);\n                            }\n                            tn[tl] = 0;\n                            jclass tc = (*env)->FindClass(env, tn);\n                            if (tc == NULL || (*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }\n                            jobject o = stack[sp - 1].l;\n                            if (o != NULL && !(*env)->IsInstanceOf(env, o, tc)) {\n                                (*env)->DeleteLocalRef(env, tc);\n                                jclass cc = (*env)->FindClass(env, \"java/lang/ClassCastException\");\n                                if (cc != NULL) (*env)->ThrowNew(env, cc, tn);\n                                if (cc != NULL) (*env)->DeleteLocalRef(env, cc);\n                                VM_HANDLE_PENDING_OR_RETURN();\n                                continue;\n                            }\n                            (*env)->DeleteLocalRef(env, tc);\n                            if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }\n                            break;\n                        }\n                        case VM_OP_INSTANCEOF: {\n                            if (sp < 1) return VM_STATE_EXCEPTION;\n                            uint32_t site = (uint32_t)(op_pc - bc);\n                            uint8_t tl = *pc++;\n                            uint8_t tk = *pc++;\n                            if (tl == 0 || tl > 240) return VM_STATE_EXCEPTION;\n                            char tn[256];\n                            for (uint8_t ti = 0; ti < tl; ti++) {\n                                uint8_t eb = *pc++;\n                                uint8_t mk = aide_vm_lit_mask(tk, (uint32_t)ti, (uint32_t)method_variant_id, site, (uint32_t)tl, VM_OP_INSTANCEOF);\n                                tn[ti] = (char)aide_vm_lit_xor8(eb, mk, site ^ ((uint32_t)tl << 8) ^ (uint32_t)ti);\n                            }\n                            tn[tl] = 0;\n                            jclass tc = (*env)->FindClass(env, tn);\n                            if (tc == NULL || (*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }\n                            jobject o = stack[sp - 1].l;\n                            stack[sp - 1].i = (o != NULL && (*env)->IsInstanceOf(env, o, tc)) ? 1 : 0;\n                            (*env)->DeleteLocalRef(env, tc);\n                            if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }\n                            break;\n                        }\n                        case VM_OP_MONITORENTER: {\n                            if (sp < 1) return VM_STATE_EXCEPTION;\n                            jobject o = stack[--sp].l;\n                            if (o == NULL) { throw_npe(env, \"monitorenter null\"); VM_HANDLE_PENDING_OR_RETURN(); continue; }\n                            if ((*env)->MonitorEnter(env, o) != JNI_OK || (*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }\n                            break;\n                        }\n                        case VM_OP_MONITOREXIT: {\n                            if (sp < 1) return VM_STATE_EXCEPTION;\n                            jobject o = stack[--sp].l;\n                            if (o == NULL) { throw_npe(env, \"monitorexit null\"); VM_HANDLE_PENDING_OR_RETURN(); continue; }\n                            if ((*env)->MonitorExit(env, o) != JNI_OK || (*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }\n                            break;\n                        }\n\n                        case VM_OP_INVOKEVIRTUAL:\n                        case VM_OP_INVOKESPECIAL:\n                        case VM_OP_INVOKESTATIC:\n                        case VM_OP_INVOKEINTERFACE: {\n                            const uint8_t *call_pc = pc - 1;\n                            uint16_t mid = vm_read_u16(pc); pc += 2;\n                            aide_vm_shadow_sync_all(env, shadow_arrays, 16);\n                            if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }\n                            if (vm_call_method(env, thiz, method_refs, method_ref_count, mid, stack, &sp, stack_cap) != VM_STATE_OK) {\n                                int handled = vm_handle_pending_exception(env, bc, ex_table, ex_table_count, ex_types, ex_type_count, (uint32_t)(call_pc - bc), stack, &sp, &pc);\n                                if (handled <= 0) return VM_STATE_EXCEPTION;\n                            }\n                            break;\n                        }\n\n                        case VM_OP_CALL_NATIVE: {\n                            uint16_t bid = vm_read_u16(pc); pc += 2;\n                            if ((int)bid >= bridge_count) {\n                                log_debug(\"[VM] bridge id out of range: %u\\n\", (unsigned)bid);\n                                return VM_STATE_EXCEPTION;\n                            }\n                            aide_vm_shadow_sync_all(env, shadow_arrays, 16);\n                            if ((*env)->ExceptionCheck(env)) { VM_HANDLE_PENDING_OR_RETURN(); continue; }\n                            bridges[bid](env, thiz, locals, stack, &sp, local_count, stack_cap, &vm_state);\n                            if (vm_state != VM_STATE_OK) {\n                                uint32_t cur_pc = (uint32_t)(pc - bc) - 3;\n                                int handled = 0;\n                                jthrowable ex_obj = (*env)->ExceptionOccurred(env);\n                                if (ex_obj != NULL) {\n                                    (*env)->ExceptionClear(env);\n                                    for (int exi = 0; exi < ex_table_count; exi++) {\n                                        if (cur_pc >= ex_table[exi].start_pc && cur_pc < ex_table[exi].end_pc) {\n                                            if (ex_table[exi].catch_type_idx == 0xFFFFu) {\n                                                sp = 0;\n                                                stack[sp++].l = (jobject)ex_obj;\n                                                pc = bc + ex_table[exi].handler_pc;\n                                                vm_state = VM_STATE_OK;\n                                                handled = 1;\n                                                break;\n                                            } else {\n                                                uint16_t tidx = ex_table[exi].catch_type_idx;\n                                                if ((int)tidx < ex_type_count) {\n                                                    jclass ex_cls = (*env)->FindClass(env, ex_types[tidx]);\n                                                    if (ex_cls == NULL || (*env)->ExceptionCheck(env)) {\n                                                        (*env)->ExceptionClear(env);\n                                                        continue;\n                                                    }\n                                                    if ((*env)->IsInstanceOf(env, ex_obj, ex_cls)) {\n                                                        sp = 0;\n                                                        stack[sp++].l = (jobject)ex_obj;\n                                                        pc = bc + ex_table[exi].handler_pc;\n                                                        vm_state = VM_STATE_OK;\n                                                        handled = 1;\n                                                        (*env)->DeleteLocalRef(env, ex_cls);\n                                                        break;\n                                                    }\n                                                    (*env)->DeleteLocalRef(env, ex_cls);\n                                                }\n                                            }\n                                        }\n                                    }\n                                    if (!handled) {\n                                        (*env)->Throw(env, ex_obj);\n                                    }\n                                }\n                                if (!handled) return vm_state;\n                            }\n                            break;\n                        }\n\n                        case VM_OP_ATHROW: {\n                            if (sp < 1) return VM_STATE_EXCEPTION;\n                            jobject _exo = stack[--sp].l;\n                            if (_exo == NULL) {\n                                throw_npe(env, \"athrow null\");\n                                _exo = (jobject)(*env)->ExceptionOccurred(env);\n                                if (_exo == NULL) return VM_STATE_EXCEPTION;\n                                (*env)->ExceptionClear(env);\n                            }\n                            (*env)->Throw(env, (jthrowable)_exo);\n                            uint32_t cur_pc = (uint32_t)(pc - bc) - 1;\n                            int handled = 0;\n                            for (int exi = 0; exi < ex_table_count; exi++) {\n                                if (cur_pc >= ex_table[exi].start_pc && cur_pc < ex_table[exi].end_pc) {\n                                    if (ex_table[exi].catch_type_idx == 0xFFFFu) {\n                                        (*env)->ExceptionClear(env);\n                                        sp = 0;\n                                        stack[sp++].l = _exo;\n                                        pc = bc + ex_table[exi].handler_pc;\n                                        handled = 1;\n                                        break;\n                                    } else {\n                                        uint16_t tidx = ex_table[exi].catch_type_idx;\n                                        if ((int)tidx < ex_type_count) {\n                                            jclass ex_cls = (*env)->FindClass(env, ex_types[tidx]);\n                                            if (ex_cls == NULL || (*env)->ExceptionCheck(env)) {\n                                                (*env)->ExceptionClear(env);\n                                                continue;\n                                            }\n                                            if ((*env)->IsInstanceOf(env, _exo, ex_cls)) {\n                                                (*env)->ExceptionClear(env);\n                                                sp = 0;\n                                                stack[sp++].l = _exo;\n                                                pc = bc + ex_table[exi].handler_pc;\n                                                handled = 1;\n                                                (*env)->DeleteLocalRef(env, ex_cls);\n                                                break;\n                                            }\n                                            (*env)->DeleteLocalRef(env, ex_cls);\n                                        }\n                                    }\n                                }\n                            }\n                            if (!handled) return VM_STATE_EXCEPTION;\n                            break;\n                        }\n\n                        case VM_OP_EXCEPTION_ENTER: break;\n\n                        case VM_OP_RETURN:  VM_RETURN_OK();\n                        case VM_OP_IRETURN: { if (sp < 1) return VM_STATE_EXCEPTION; out_ret->i = stack[--sp].i; VM_RETURN_OK(); }\n                        case VM_OP_LRETURN: { if (sp < 1) return VM_STATE_EXCEPTION; out_ret->j = stack[--sp].j; VM_RETURN_OK(); }\n                        case VM_OP_FRETURN: { if (sp < 1) return VM_STATE_EXCEPTION; out_ret->f = stack[--sp].f; VM_RETURN_OK(); }\n                        case VM_OP_DRETURN: { if (sp < 1) return VM_STATE_EXCEPTION; out_ret->d = stack[--sp].d; VM_RETURN_OK(); }\n                        case VM_OP_ARETURN: { if (sp < 1) return VM_STATE_EXCEPTION; out_ret->l = stack[--sp].l; VM_RETURN_OK(); }\n\n                        default:\n                            log_debug(\"[VM] unknown opcode 0x%02X at offset %ld\\n\",\n                                      (unsigned)op, (long)(pc - bc - 1));\n                            return VM_STATE_EXCEPTION;\n                    }\n                }\n#undef VM_HANDLE_PENDING_OR_RETURN\n#undef VM_RETURN_EXCEPTION\n#undef VM_RETURN_OK\n            }\n";
    private static final String RUNTIME_BODY_PART1 = "            typedef void (*vmp_bridge_fn)(JNIEnv*, jobject, StackValue*, StackValue*, int*, int, int, int*);\ntypedef struct { const char *owner; const char *name; const char *desc; jclass cls; jfieldID fid; } vmp_static_field_ref;\ntypedef struct { const char *owner; const char *name; const char *desc; int opcode; jclass cls; jmethodID mid; } vmp_method_ref;\ntypedef struct { uint16_t start_pc; uint16_t end_pc; uint16_t handler_pc; uint16_t catch_type_idx; } vmp_ex_entry;\n\n            uint32_t aide_vm_last_pc = 0;\n            uint32_t aide_vm_last_op = 0;\n            uint32_t aide_vm_last_sp = 0;\n            uint32_t aide_vm_last_reason = 0;\n            uint32_t aide_vm_last_mid = 0;\n            uint32_t aide_vm_last_argc = 0;\n\n            static inline uint16_t vm_read_u16(const uint8_t *p) {\n                return ((uint16_t)p[0] << 8) | (uint16_t)p[1];\n            }\n\n            static inline int16_t vm_read_i16(const uint8_t *p) {\n                return (int16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);\n            }\n\n            static inline int32_t vm_read_i32(const uint8_t *p) {\n                return (int32_t)(((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)\n                               | ((uint32_t)p[2] << 8)  | (uint32_t)p[3]);\n            }\n\n            static inline int64_t vm_read_i64(const uint8_t *p) {\n                return (int64_t)(((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48)\n                               | ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32)\n                               | ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16)\n                               | ((uint64_t)p[6] << 8)  | (uint64_t)p[7]);\n            }\n\n            static inline float vm_read_f32(const uint8_t *p) {\n                uint32_t u = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)\n                           | ((uint32_t)p[2] << 8)  | (uint32_t)p[3];\n                float f;\n                memcpy(&f, &u, 4);\n                return f;\n            }\n\n            static inline double vm_read_f64(const uint8_t *p) {\n                uint64_t u = ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48)\n                           | ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32)\n                           | ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16)\n                           | ((uint64_t)p[6] << 8)  | (uint64_t)p[7];\n                double d;\n                memcpy(&d, &u, 8);\n                return d;\n            }\n\n            static void vm_throw_arith(JNIEnv* env, const char* msg) {\n                throw_arith(env, msg);\n            }\n\n            static void aide_vm_shadow_init(aide_vm_shadow_array *slot) {\n                memset(slot, 0, sizeof(*slot));\n                slot->dirty_lo = 0x7fffffff;\n                slot->dirty_hi = 0;\n            }\n\n            static void aide_vm_shadow_release(JNIEnv *env, aide_vm_shadow_array *slot) {\n                if (slot == NULL) return;\n                if (slot->ref != NULL && slot->data != NULL && slot->dirty) {\n                    jint lo = slot->dirty_lo < 0 ? 0 : slot->dirty_lo;\n                    jint hi = slot->dirty_hi > slot->length ? slot->length : slot->dirty_hi;\n                    if (hi > lo) {\n                        void *ptr = (uint8_t*)slot->data + ((size_t)lo * (size_t)slot->elem_size);\n                        switch (slot->type_tag) {\n                            case 'Z': (*env)->SetBooleanArrayRegion(env, (jbooleanArray)slot->ref, lo, hi - lo, (const jboolean*)ptr); break;\n                            case 'B': (*env)->SetByteArrayRegion(env, (jbyteArray)slot->ref, lo, hi - lo, (const jbyte*)ptr); break;\n                            case 'C': (*env)->SetCharArrayRegion(env, (jcharArray)slot->ref, lo, hi - lo, (const jchar*)ptr); break;\n                            case 'S': (*env)->SetShortArrayRegion(env, (jshortArray)slot->ref, lo, hi - lo, (const jshort*)ptr); break;\n                            case 'I': (*env)->SetIntArrayRegion(env, (jintArray)slot->ref, lo, hi - lo, (const jint*)ptr); break;\n                            case 'J': (*env)->SetLongArrayRegion(env, (jlongArray)slot->ref, lo, hi - lo, (const jlong*)ptr); break;\n                            case 'F': (*env)->SetFloatArrayRegion(env, (jfloatArray)slot->ref, lo, hi - lo, (const jfloat*)ptr); break;\n                            case 'D': (*env)->SetDoubleArrayRegion(env, (jdoubleArray)slot->ref, lo, hi - lo, (const jdouble*)ptr); break;\n                        }\n                    }\n                }\n                if (slot->data != NULL) {\n                    memset(slot->data, 0, (size_t)slot->length * (size_t)slot->elem_size);\n                    free(slot->data);\n                }\n                if (slot->ref != NULL) (*env)->DeleteLocalRef(env, slot->ref);\n                aide_vm_shadow_init(slot);\n            }\n\n            static void aide_vm_shadow_sync_all(JNIEnv *env, aide_vm_shadow_array *slots, int count) {\n                if (slots == NULL) return;\n                for (int i = 0; i < count; i++) {\n                    if (slots[i].ref != NULL) aide_vm_shadow_release(env, &slots[i]);\n                    if ((*env)->ExceptionCheck(env)) return;\n                }\n            }\n\n            static void aide_vm_shadow_sync_preserve_exception(JNIEnv *env, aide_vm_shadow_array *slots, int count) {\n                jthrowable pending = (*env)->ExceptionOccurred(env);\n                if (pending != NULL) {\n                    (*env)->ExceptionClear(env);\n                }\n                aide_vm_shadow_sync_all(env, slots, count);\n                if (pending != NULL) {\n                    if ((*env)->ExceptionCheck(env)) {\n                        (*env)->ExceptionClear(env);\n                    }\n                    (*env)->Throw(env, pending);\n                    (*env)->DeleteLocalRef(env, pending);\n                }\n            }\n\n            static size_t aide_vm_shadow_elem_size(uint8_t type_tag) {\n                switch (type_tag) {\n                    case 'Z': return sizeof(jboolean);\n                    case 'B': return sizeof(jbyte);\n                    case 'C': return sizeof(jchar);\n                    case 'S': return sizeof(jshort);\n                    case 'I': return sizeof(jint);\n                    case 'J': return sizeof(jlong);\n                    case 'F': return sizeof(jfloat);\n                    case 'D': return sizeof(jdouble);\n                    default: return 0;\n                }\n            }\n\n            static int aide_vm_shadow_copy_in(JNIEnv *env, aide_vm_shadow_array *slot, jarray arr, uint8_t type_tag) {\n                size_t elem = aide_vm_shadow_elem_size(type_tag);\n                if (elem == 0 || arr == NULL) return VM_STATE_EXCEPTION;\n                jint len = (*env)->GetArrayLength(env, arr);\n                if ((*env)->ExceptionCheck(env)) return VM_STATE_EXCEPTION;\n                size_t bytes = (size_t)len * elem;\n                void *buf = bytes == 0 ? calloc(1, 1) : malloc(bytes);\n                if (buf == NULL) {\n                    jclass oom = (*env)->FindClass(env, \"java/lang/OutOfMemoryError\");\n                    if (oom != NULL) (*env)->ThrowNew(env, oom, \"shadow array allocation failed\");\n                    if (oom != NULL) (*env)->DeleteLocalRef(env, oom);\n                    return VM_STATE_EXCEPTION;\n                }\n                if (len > 0) {\n                    switch (type_tag) {\n                        case 'Z': (*env)->GetBooleanArrayRegion(env, (jbooleanArray)arr, 0, len, (jboolean*)buf); break;\n                        case 'B': (*env)->GetByteArrayRegion(env, (jbyteArray)arr, 0, len, (jbyte*)buf); break;\n                        case 'C': (*env)->GetCharArrayRegion(env, (jcharArray)arr, 0, len, (jchar*)buf); break;\n                        case 'S': (*env)->GetShortArrayRegion(env, (jshortArray)arr, 0, len, (jshort*)buf); break;\n                        case 'I': (*env)->GetIntArrayRegion(env, (jintArray)arr, 0, len, (jint*)buf); break;\n                        case 'J': (*env)->GetLongArrayRegion(env, (jlongArray)arr, 0, len, (jlong*)buf); break;\n                        case 'F': (*env)->GetFloatArrayRegion(env, (jfloatArray)arr, 0, len, (jfloat*)buf); break;\n                        case 'D': (*env)->GetDoubleArrayRegion(env, (jdoubleArray)arr, 0, len, (jdouble*)buf); break;\n                    }\n                    if ((*env)->ExceptionCheck(env)) {\n                        memset(buf, 0, bytes);\n                        free(buf);\n                        return VM_STATE_EXCEPTION;\n                    }\n                }\n                slot->ref = (jarray)(*env)->NewLocalRef(env, arr);\n                if (slot->ref == NULL && arr != NULL) {\n                    memset(buf, 0, bytes);\n                    free(buf);\n                    return VM_STATE_EXCEPTION;\n                }\n                slot->data = buf;\n                slot->length = len;\n                slot->elem_size = (jint)elem;\n                slot->type_tag = type_tag;\n                slot->dirty = 0;\n                slot->dirty_lo = 0x7fffffff;\n                slot->dirty_hi = 0;\n                return VM_STATE_OK;\n            }\n\n            static aide_vm_shadow_array* aide_vm_shadow_get(JNIEnv *env, aide_vm_shadow_array *slots, int count, jarray arr, uint8_t type_tag) {\n                if (arr == NULL) return NULL;\n                int free_slot = -1;\n                for (int i = 0; i < count; i++) {\n                    if (slots[i].ref != NULL) {\n                        if (slots[i].type_tag == type_tag && (*env)->IsSameObject(env, slots[i].ref, arr)) return &slots[i];\n                    } else if (free_slot < 0) {\n                        free_slot = i;\n                    }\n                }\n                if (free_slot < 0) {\n                    free_slot = 0;\n                    aide_vm_shadow_release(env, &slots[free_slot]);\n                    if ((*env)->ExceptionCheck(env)) return NULL;\n                }\n                aide_vm_shadow_init(&slots[free_slot]);\n                if (aide_vm_shadow_copy_in(env, &slots[free_slot], arr, type_tag) != VM_STATE_OK) return NULL;\n                return &slots[free_slot];\n            }\n\n            static int aide_vm_shadow_check_index(JNIEnv *env, aide_vm_shadow_array *slot, jint idx) {\n                if (slot == NULL) return VM_STATE_EXCEPTION;\n                if (idx >= 0 && idx < slot->length) return VM_STATE_OK;\n                char msg[96];\n                snprintf(msg, sizeof(msg), \"index %d out of bounds for length %d\", (int)idx, (int)slot->length);\n                throw_aioobe(env, msg);\n                return VM_STATE_EXCEPTION;\n            }\n\n            static int aide_vm_shadow_load(JNIEnv *env, aide_vm_shadow_array *slots, int count, jarray arr, uint8_t type_tag, jint idx, StackValue *out) {\n                aide_vm_shadow_array *slot = aide_vm_shadow_get(env, slots, count, arr, type_tag);\n                if (aide_vm_shadow_check_index(env, slot, idx) != VM_STATE_OK) return VM_STATE_EXCEPTION;\n                switch (type_tag) {\n                    case 'Z': out->i = (jint)((jboolean*)slot->data)[idx]; break;\n                    case 'B': out->i = (jint)((jbyte*)slot->data)[idx]; break;\n                    case 'C': out->i = (jint)((jchar*)slot->data)[idx]; break;\n                    case 'S': out->i = (jint)((jshort*)slot->data)[idx]; break;\n                    case 'I': out->i = ((jint*)slot->data)[idx]; break;\n                    case 'J': out->j = ((jlong*)slot->data)[idx]; break;\n                    case 'F': out->f = ((jfloat*)slot->data)[idx]; break;\n                    case 'D': out->d = ((jdouble*)slot->data)[idx]; break;\n                    default: return VM_STATE_EXCEPTION;\n                }\n                return VM_STATE_OK;\n            }\n\n            static int aide_vm_shadow_store(JNIEnv *env, aide_vm_shadow_array *slots, int count, jarray arr, uint8_t type_tag, jint idx, StackValue value) {\n                aide_vm_shadow_array *slot = aide_vm_shadow_get(env, slots, count, arr, type_tag);\n                if (aide_vm_shadow_check_index(env, slot, idx) != VM_STATE_OK) return VM_STATE_EXCEPTION;\n                switch (type_tag) {\n                    case 'Z': ((jboolean*)slot->data)[idx] = (value.i != 0 ? JNI_TRUE : JNI_FALSE); break;\n                    case 'B': ((jbyte*)slot->data)[idx] = (jbyte)value.i; break;\n                    case 'C': ((jchar*)slot->data)[idx] = (jchar)value.i; break;\n                    case 'S': ((jshort*)slot->data)[idx] = (jshort)value.i; break;\n                    case 'I': ((jint*)slot->data)[idx] = value.i; break;\n                    case 'J': ((jlong*)slot->data)[idx] = value.j; break;\n                    case 'F': ((jfloat*)slot->data)[idx] = value.f; break;\n                    case 'D': ((jdouble*)slot->data)[idx] = value.d; break;\n                    default: return VM_STATE_EXCEPTION;\n                }\n                slot->dirty = 1;\n                if (idx < slot->dirty_lo) slot->dirty_lo = idx;\n                if (idx + 1 > slot->dirty_hi) slot->dirty_hi = idx + 1;\n                return VM_STATE_OK;\n            }\n\n            static int aide_vm_shadow_length(JNIEnv *env, aide_vm_shadow_array *slots, int count, jarray arr, jint *out) {\n                if (arr == NULL) return VM_STATE_EXCEPTION;\n                for (int i = 0; i < count; i++) {\n                    if (slots[i].ref != NULL && (*env)->IsSameObject(env, slots[i].ref, arr)) {\n                        *out = slots[i].length;\n                        return VM_STATE_OK;\n                    }\n                }\n                *out = (*env)->GetArrayLength(env, arr);\n                return (*env)->ExceptionCheck(env) ? VM_STATE_EXCEPTION : VM_STATE_OK;\n            }\n\n            static int vm_handle_exception_object(JNIEnv *env, const uint8_t *bc, const vmp_ex_entry *ex_table, int ex_table_count,\n                                                  const char **ex_types, int ex_type_count, uint32_t cur_pc,\n                                                  jthrowable ex_obj, StackValue *stack, int *sp, const uint8_t **pc) {\n                if (ex_obj == NULL) return 0;\n                for (int exi = 0; exi < ex_table_count; exi++) {\n                    if (cur_pc >= ex_table[exi].start_pc && cur_pc < ex_table[exi].end_pc) {\n                        if (ex_table[exi].catch_type_idx == 0xFFFFu) {\n                            (*env)->ExceptionClear(env);\n                            *sp = 0;\n                            stack[(*sp)++].l = (jobject)ex_obj;\n                            *pc = bc + ex_table[exi].handler_pc;\n                            return 1;\n                        }\n                        uint16_t tidx = ex_table[exi].catch_type_idx;\n                        if ((int)tidx < ex_type_count) {\n                            jclass ex_cls = (*env)->FindClass(env, ex_types[tidx]);\n                            if (ex_cls == NULL || (*env)->ExceptionCheck(env)) {\n                                (*env)->ExceptionClear(env);\n                                continue;\n                            }\n                            if ((*env)->IsInstanceOf(env, ex_obj, ex_cls)) {\n                                (*env)->ExceptionClear(env);\n                                *sp = 0;\n                                stack[(*sp)++].l = (jobject)ex_obj;\n                                *pc = bc + ex_table[exi].handler_pc;\n                                (*env)->DeleteLocalRef(env, ex_cls);\n                                return 1;\n                            }\n                            (*env)->DeleteLocalRef(env, ex_cls);\n                        }\n                    }\n                }\n                return 0;\n            }\n\n            static int vm_handle_pending_exception(JNIEnv *env, const uint8_t *bc, const vmp_ex_entry *ex_table, int ex_table_count,\n                                                   const char **ex_types, int ex_type_count, uint32_t cur_pc,\n                                                   StackValue *stack, int *sp, const uint8_t **pc) {\n                jthrowable ex_obj = (*env)->ExceptionOccurred(env);\n                return vm_handle_exception_object(env, bc, ex_table, ex_table_count, ex_types, ex_type_count, cur_pc, ex_obj, stack, sp, pc);\n            }\n\n            static jclass vm_resolve_class_literal(JNIEnv *env, const char *name) {\n                if (name == NULL || name[0] == 0) return NULL;\n                if (name[1] == 0) {\n                    const char *boxed = NULL;\n                    switch (name[0]) {\n                        case 'Z': boxed = \"java/lang/Boolean\"; break;\n                        case 'B': boxed = \"java/lang/Byte\"; break;\n                        case 'C': boxed = \"java/lang/Character\"; break;\n                        case 'S': boxed = \"java/lang/Short\"; break;\n                        case 'I': boxed = \"java/lang/Integer\"; break;\n                        case 'J': boxed = \"java/lang/Long\"; break;\n                        case 'F': boxed = \"java/lang/Float\"; break;\n                        case 'D': boxed = \"java/lang/Double\"; break;\n                        case 'V': boxed = \"java/lang/Void\"; break;\n                        default: break;\n                    }\n                    if (boxed != NULL) {\n                        jclass bc = (*env)->FindClass(env, boxed);\n                        if (bc == NULL || (*env)->ExceptionCheck(env)) return NULL;\n                        jfieldID fid = (*env)->GetStaticFieldID(env, bc, \"TYPE\", \"Ljava/lang/Class;\");\n                        if (fid == NULL || (*env)->ExceptionCheck(env)) { (*env)->DeleteLocalRef(env, bc); return NULL; }\n                        jclass result = (jclass)(*env)->GetStaticObjectField(env, bc, fid);\n                        (*env)->DeleteLocalRef(env, bc);\n                        return result;\n                    }\n                }\n                return (*env)->FindClass(env, name);\n            }\n\n            static jobject vm_new_multi_array(JNIEnv *env, const char *desc, const jint *dims, int depth, int max_depth) {\n                if (depth >= max_depth) return NULL;\n                jint len = dims[depth];\n                if (len < 0) {\n                    jclass ex = (*env)->FindClass(env, \"java/lang/NegativeArraySizeException\");\n                    if (ex != NULL) (*env)->ThrowNew(env, ex, \"negative array size\");\n                    if (ex != NULL) (*env)->DeleteLocalRef(env, ex);\n                    return NULL;\n                }\n                int rank = 0;\n                while (desc[rank] == '[') rank++;\n                const char *leaf = desc + rank;\n                int remaining_rank = rank - depth - 1;\n                if (remaining_rank == 0 && depth + 1 == max_depth) {\n                    switch (*leaf) {\n                        case 'Z': return (jobject)(*env)->NewBooleanArray(env, len);\n                        case 'B': return (jobject)(*env)->NewByteArray(env, len);\n                        case 'C': return (jobject)(*env)->NewCharArray(env, len);\n                        case 'S': return (jobject)(*env)->NewShortArray(env, len);\n                        case 'I': return (jobject)(*env)->NewIntArray(env, len);\n                        case 'J': return (jobject)(*env)->NewLongArray(env, len);\n                        case 'F': return (jobject)(*env)->NewFloatArray(env, len);\n                        case 'D': return (jobject)(*env)->NewDoubleArray(env, len);\n                        default: break;\n                    }\n                }\n                char component_desc[256];\n                if (remaining_rank <= 0) {\n                    snprintf(component_desc, sizeof(component_desc), \"%s\", leaf);\n                } else {\n                    int pos = 0;\n                    for (int i = 0; i < remaining_rank && pos < (int)sizeof(component_desc) - 1; i++) component_desc[pos++] = '[';\n                    snprintf(component_desc + pos, sizeof(component_desc) - (size_t)pos, \"%s\", leaf);\n                }\n                jclass component = (*env)->FindClass(env, component_desc);\n                memset(component_desc, 0, sizeof(component_desc));\n                if (component == NULL || (*env)->ExceptionCheck(env)) return NULL;\n                jobjectArray outer = (*env)->NewObjectArray(env, len, component, NULL);\n                (*env)->DeleteLocalRef(env, component);\n                if (outer == NULL || (*env)->ExceptionCheck(env)) return (jobject)outer;\n                if (depth + 1 < max_depth) {\n                    for (jint i = 0; i < len; i++) {\n                        jobject child = vm_new_multi_array(env, desc, dims, depth + 1, max_depth);\n                        if (child == NULL || (*env)->ExceptionCheck(env)) return (jobject)outer;\n                        (*env)->SetObjectArrayElement(env, outer, i, child);\n                        (*env)->DeleteLocalRef(env, child);\n                        if ((*env)->ExceptionCheck(env)) return (jobject)outer;\n                    }\n                }\n                return (jobject)outer;\n            }\n\n            static uint64_t aide_vmp_mix(uint64_t x) {\n                x ^= x >> 30; x *= 0xBF58476D1CE4E5B9ULL;\n                x ^= x >> 27; x *= 0x94D049BB133111EBULL;\n                return x ^ (x >> 31);\n            }\n\n            static uint8_t aide_vmp_cipher_byte(const uint8_t *cipher_a, const uint8_t *cipher_b, uint32_t idx) {\n                uint8_t mask = (uint8_t)(cipher_b[idx] ^ (uint8_t)(idx * 29u + 7u));\n                uint8_t x = (uint8_t)(cipher_a[idx] - (uint8_t)(idx * 17u + 31u));\n                return (uint8_t)(x ^ mask);\n            }\n\n            static uint64_t aide_vmp_mask_mix(uint64_t salt, uint64_t x) {\n                return aide_vmp_mix(x ^ salt);\n            }\n\n            static uint64_t aide_vmp_key_word(const uint64_t *key_a, const uint64_t *key_b, uint32_t idx, uint64_t salt) {\n                uint32_t rot = (uint32_t)(7u + ((idx * 13u + 11u) % 57u));\n                uint64_t add = aide_vmp_mask_mix(salt, ((uint64_t)idx << 32) ^ 0xA24BAED4963EE407ULL);\n                uint64_t mask = key_b[idx] ^ aide_vmp_mask_mix(salt, (uint64_t)idx + 0x9E3779B97F4A7C15ULL);\n                uint64_t x = key_a[idx] - add;\n                return ((x >> rot) | (x << (64u - rot))) ^ mask;\n            }\n\n            int aide_vmp_refill(uint8_t *out, const uint8_t *cipher_a, const uint8_t *cipher_b,\n                                const uint64_t *key_a, const uint64_t *key_b, uint32_t total,\n                                uint64_t salt, uint64_t hash_part_a, uint64_t hash_part_b) {\n                for (uint32_t blk = 0; blk * 64 < total; blk++) {\n                    uint32_t key_base = blk * 3u;\n                    uint64_t k0 = aide_vmp_key_word(key_a, key_b, key_base, salt);\n                    uint64_t k1 = aide_vmp_key_word(key_a, key_b, key_base + 1u, salt);\n                    uint64_t counter = aide_vmp_key_word(key_a, key_b, key_base + 2u, salt);\n                    uint32_t sub[4] = { (uint32_t)(k0>>32), (uint32_t)k0, (uint32_t)(k1>>32), (uint32_t)k1 };\n                    uint32_t base = blk * 64;\n                    uint32_t end = base + 64; if (end > total) end = total;\n                    uint8_t ks[8];\n                    for (int i = 0; i < 8; i++) {\n                        uint32_t v0 = (uint32_t)(counter >> 32), v1 = (uint32_t)counter;\n                        uint32_t s = 0;\n                        for (int r = 0; r < 96; r++) {\n                            v0 += (((v1 << 4) ^ (v1 >> 5)) + v1) ^ (s + sub[s & 3]);\n                            s += 0x9E3779B9u;\n                            v1 += (((v0 << 4) ^ (v0 >> 5)) + v0) ^ (s + sub[(s >> 11) & 3]);\n                        }\n                        ks[0] = (uint8_t)(v0 >> 24); ks[1] = (uint8_t)(v0 >> 16);\n                        ks[2] = (uint8_t)(v0 >> 8);  ks[3] = (uint8_t)v0;\n                        ks[4] = (uint8_t)(v1 >> 24); ks[5] = (uint8_t)(v1 >> 16);\n                        ks[6] = (uint8_t)(v1 >> 8);  ks[7] = (uint8_t)v1;\n                        uint32_t off = base + (uint32_t)i * 8u;\n                        for (int j = 0; j < 8; j++) {\n                            uint32_t o = off + (uint32_t)j;\n                            if (o < end) out[o] = aide_vmp_cipher_byte(cipher_a, cipher_b, o) ^ ks[j];\n                        }\n                        counter = counter + 1;\n                    }\n                }\n                uint64_t h = 0xCBF29CE484222325ULL;\n                for (uint32_t i = 0; i < total; i++) {\n                    h ^= (uint64_t)(out[i] + (uint8_t)i);\n                    h *= 0x100000001B3ULL;\n                    h ^= h >> 29;\n                }\n                uint64_t expected_mask = hash_part_b ^ aide_vmp_mask_mix(salt, 0xBB67AE8584CAA73BULL);\n                uint64_t expected_x = hash_part_a - 0xD6E8FEB86659FD93ULL;\n                uint64_t expected = ((expected_x >> 17) | (expected_x << 47)) ^ expected_mask;\n                if (h != expected) {\n                    memset(out, 0, total);\n                    return 1;\n                }\n                return 0;\n            }\n\n            static int vm_call_fail(uint32_t reason, uint16_t method_id, uint32_t argc) {\n                aide_vm_last_reason = reason;\n                aide_vm_last_mid = method_id;\n                aide_vm_last_argc = argc;\n                return VM_STATE_EXCEPTION;\n            }\n\n            static int vm_call_method(JNIEnv *env, jobject thiz, vmp_method_ref *method_refs, int method_ref_count,\n                                      uint16_t method_id, StackValue *stack, int *sp, int stack_cap) {\n                aide_vm_last_reason = 0;\n                aide_vm_last_mid = method_id;\n                aide_vm_last_argc = 0;\n                if ((int)method_id >= method_ref_count) return vm_call_fail(1u, method_id, 0u);\n                vmp_method_ref *mr = &method_refs[method_id];\n                const char *p = mr->desc;\n                if (p == NULL || *p++ != '(') return vm_call_fail(2u, method_id, 0u);\n                const char *args_start = p;\n                int argc = 0;\n                while (*p && *p != ')') {\n                    if (argc >= 255) return vm_call_fail(3u, method_id, (uint32_t)argc);\n                    while (*p == '[') p++;\n                    if (*p == 'L') { while (*p && *p != ';') p++; if (*p != ';') return vm_call_fail(4u, method_id, (uint32_t)argc); p++; }\n                    else if (*p == 'Z' || *p == 'B' || *p == 'C' || *p == 'S' || *p == 'I' || *p == 'J' || *p == 'F' || *p == 'D') p++;\n                    else return vm_call_fail(5u, method_id, (uint32_t)argc);\n                    argc++;\n                }\n                aide_vm_last_argc = (uint32_t)argc;\n                if (*p != ')') return vm_call_fail(6u, method_id, (uint32_t)argc);\n                char ret = *(++p);\n                jvalue args[256];\n                const char *arg_pos[256];\n                p = args_start;\n                for (int i = 0; i < argc; i++) {\n                    arg_pos[i] = p;\n                    while (*p == '[') p++;\n                    if (*p == 'L') { while (*p && *p != ';') p++; if (*p != ';') return vm_call_fail(7u, method_id, (uint32_t)argc); p++; }\n                    else p++;\n                }\n                if (*sp < argc) return vm_call_fail(8u, method_id, (uint32_t)argc);\n                for (int i = argc - 1; i >= 0; i--) {\n                    const char *a = arg_pos[i];\n                    while (*a == '[') a++;\n                    char t = *arg_pos[i] == '[' ? '[' : *a;\n                    StackValue v = stack[--(*sp)];\n                    switch (t) {\n                        case 'Z': args[i].z = (v.i != 0 ? JNI_TRUE : JNI_FALSE); break;\n                        case 'B': args[i].b = (jbyte)v.i; break;\n                        case 'C': args[i].c = (jchar)v.i; break;\n                        case 'S': args[i].s = (jshort)v.i; break;\n                        case 'I': args[i].i = v.i; break;\n                        case 'J': args[i].j = v.j; break;\n                        case 'F': args[i].f = v.f; break;\n                        case 'D': args[i].d = v.d; break;\n                        case 'L': case '[': args[i].l = v.l; break;\n                        default: return vm_call_fail(9u, method_id, (uint32_t)argc);\n                    }\n                }\n                jobject recv = NULL;\n                if (mr->opcode != 184) {\n                    if (*sp < 1) return vm_call_fail(10u, method_id, (uint32_t)argc);\n                    recv = stack[--(*sp)].l;\n                    if (recv == NULL) { throw_npe(env, \"invoke null receiver\"); return vm_call_fail(11u, method_id, (uint32_t)argc); }\n                }\n                if (ret != 'V' && *sp >= stack_cap) return vm_call_fail(12u, method_id, (uint32_t)argc);\n                if (mr->opcode == 184) {\n                    switch (ret) {\n                        case 'V': (*env)->CallStaticVoidMethodA(env, mr->cls, mr->mid, args); break;\n                        case 'Z': stack[(*sp)++].i = (*env)->CallStaticBooleanMethodA(env, mr->cls, mr->mid, args); break;\n                        case 'B': stack[(*sp)++].i = (*env)->CallStaticByteMethodA(env, mr->cls, mr->mid, args); break;\n                        case 'C': stack[(*sp)++].i = (*env)->CallStaticCharMethodA(env, mr->cls, mr->mid, args); break;\n                        case 'S': stack[(*sp)++].i = (*env)->CallStaticShortMethodA(env, mr->cls, mr->mid, args); break;\n                        case 'I': stack[(*sp)++].i = (*env)->CallStaticIntMethodA(env, mr->cls, mr->mid, args); break;\n                        case 'J': stack[(*sp)++].j = (*env)->CallStaticLongMethodA(env, mr->cls, mr->mid, args); break;\n                        case 'F': stack[(*sp)++].f = (*env)->CallStaticFloatMethodA(env, mr->cls, mr->mid, args); break;\n                        case 'D': stack[(*sp)++].d = (*env)->CallStaticDoubleMethodA(env, mr->cls, mr->mid, args); break;\n                        case 'L': case '[': stack[(*sp)++].l = (*env)->CallStaticObjectMethodA(env, mr->cls, mr->mid, args); break;\n                        default: return vm_call_fail(13u, method_id, (uint32_t)argc);\n                    }\n                } else if (mr->opcode == 183) {\n                    if (strcmp(mr->name, \"<init>\") == 0) {\n                        (*env)->CallNonvirtualVoidMethodA(env, recv, mr->cls, mr->mid, args);\n                        if ((*env)->ExceptionCheck(env)) return vm_call_fail(14u, method_id, (uint32_t)argc);\n                        return VM_STATE_OK;\n                    }\n                    switch (ret) {\n                        case 'V': (*env)->CallNonvirtualVoidMethodA(env, recv, mr->cls, mr->mid, args); break;\n                        case 'Z': stack[(*sp)++].i = (*env)->CallNonvirtualBooleanMethodA(env, recv, mr->cls, mr->mid, args); break;\n                        case 'B': stack[(*sp)++].i = (*env)->CallNonvirtualByteMethodA(env, recv, mr->cls, mr->mid, args); break;\n                        case 'C': stack[(*sp)++].i = (*env)->CallNonvirtualCharMethodA(env, recv, mr->cls, mr->mid, args); break;\n                        case 'S': stack[(*sp)++].i = (*env)->CallNonvirtualShortMethodA(env, recv, mr->cls, mr->mid, args); break;\n                        case 'I': stack[(*sp)++].i = (*env)->CallNonvirtualIntMethodA(env, recv, mr->cls, mr->mid, args); break;\n                        case 'J': stack[(*sp)++].j = (*env)->CallNonvirtualLongMethodA(env, recv, mr->cls, mr->mid, args); break;\n                        case 'F': stack[(*sp)++].f = (*env)->CallNonvirtualFloatMethodA(env, recv, mr->cls, mr->mid, args); break;\n                        case 'D': stack[(*sp)++].d = (*env)->CallNonvirtualDoubleMethodA(env, recv, mr->cls, mr->mid, args); break;\n                        case 'L': case '[': stack[(*sp)++].l = (*env)->CallNonvirtualObjectMethodA(env, recv, mr->cls, mr->mid, args); break;\n                        default: return vm_call_fail(15u, method_id, (uint32_t)argc);\n                    }\n                } else {\n                    switch (ret) {\n                        case 'V': (*env)->CallVoidMethodA(env, recv, mr->mid, args); break;\n                        case 'Z': stack[(*sp)++].i = (*env)->CallBooleanMethodA(env, recv, mr->mid, args); break;\n                        case 'B': stack[(*sp)++].i = (*env)->CallByteMethodA(env, recv, mr->mid, args); break;\n                        case 'C': stack[(*sp)++].i = (*env)->CallCharMethodA(env, recv, mr->mid, args); break;\n                        case 'S': stack[(*sp)++].i = (*env)->CallShortMethodA(env, recv, mr->mid, args); break;\n                        case 'I': stack[(*sp)++].i = (*env)->CallIntMethodA(env, recv, mr->mid, args); break;\n                        case 'J': stack[(*sp)++].j = (*env)->CallLongMethodA(env, recv, mr->mid, args); break;\n                        case 'F': stack[(*sp)++].f = (*env)->CallFloatMethodA(env, recv, mr->mid, args); break;\n                        case 'D': stack[(*sp)++].d = (*env)->CallDoubleMethodA(env, recv, mr->mid, args); break;\n                        case 'L': case '[': stack[(*sp)++].l = (*env)->CallObjectMethodA(env, recv, mr->mid, args); break;\n                        default: return vm_call_fail(16u, method_id, (uint32_t)argc);\n                    }\n                }\n                if ((*env)->ExceptionCheck(env)) return vm_call_fail(17u, method_id, (uint32_t)argc);\n                return VM_STATE_OK;\n            }\n\n            static int vm_run(JNIEnv *env, jobject thiz,\n                              const uint8_t *bc, uint32_t bc_len,\n                              StackValue *locals, int local_count,\n                              StackValue *stack, int stack_cap,\n                              vmp_bridge_fn *bridges, int bridge_count,\n                              vmp_static_field_ref *static_fields, int static_field_count,\n                              vmp_static_field_ref *instance_fields, int instance_field_count,\n                              vmp_method_ref *method_refs, int method_ref_count,\n                              const vmp_ex_entry *ex_table, int ex_table_count,\n                              const char **ex_types, int ex_type_count,\n                              int method_variant_id,\n                              StackValue *out_ret) {\n                const uint8_t *pc = bc;\n                int sp = 0;\n                int vm_state = VM_STATE_OK;\n                uint32_t vmp_dispatch_tick = 0;\n                aide_vm_shadow_array shadow_arrays[16];\n                for (int _sai = 0; _sai < 16; _sai++) aide_vm_shadow_init(&shadow_arrays[_sai]);\n                nbsp_perop_reset();\n                (void)thiz;\n\n#define VM_RETURN_OK() do { aide_vm_shadow_sync_all(env, shadow_arrays, 16); if ((*env)->ExceptionCheck(env)) return VM_STATE_EXCEPTION; return VM_STATE_OK; } while (0)\n#define VM_RETURN_EXCEPTION() do { aide_vm_shadow_sync_all(env, shadow_arrays, 16); return VM_STATE_EXCEPTION; } while (0)\n#define VM_HANDLE_PENDING_OR_RETURN() do { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled = vm_handle_pending_exception(env, bc, ex_table, ex_table_count, ex_types, ex_type_count, (uint32_t)(op_pc - bc), stack, &sp, &pc); if (_handled <= 0) return VM_STATE_EXCEPTION; } while (0)\n\n                while (1) {\n                    if (pc < bc || (uint32_t)(pc - bc) >= bc_len) {\n                        log_debug(\"[VM] PC out of bounds (offset=%ld)\\n\", (long)(pc - bc));\n                        VM_RETURN_EXCEPTION();\n                    }\n                    const uint8_t *op_pc = pc;\n                    uint8_t op = *pc++;\n                    if (((++vmp_dispatch_tick) & AIDE_VMP_PEROP_SAMPLE_MASK) == 0 && nbsp_perop_check_v(method_variant_id) != 0) {\n                        log_debug(\"[VM] anti-debug gate tripped\\n\");\n                        return VM_STATE_EXCEPTION;\n                    }\n                    switch (op) {\n                        case VM_OP_NOP: break;\n\n                        case VM_OP_CONST_I32: {\n                            if (sp >= stack_cap) return VM_STATE_EXCEPTION;\n                            stack[sp++].i = vm_read_i32(pc); pc += 4;\n                            break;\n                        }\n                        case VM_OP_CONST_I64: {\n                            if (sp >= stack_cap) return VM_STATE_EXCEPTION;\n                            stack[sp++].j = vm_read_i64(pc); pc += 8;\n                            break;\n                        }\n                        case VM_OP_CONST_F32: {\n                            if (sp >= stack_cap) return VM_STATE_EXCEPTION;\n                            stack[sp++].f = vm_read_f32(pc); pc += 4;\n                            break;\n                        }\n                        case VM_OP_CONST_F64: {\n                            if (sp >= stack_cap) return VM_STATE_EXCEPTION;\n                            stack[sp++].d = vm_read_f64(pc); pc += 8;\n                            break;\n                        }\n                        case VM_OP_CONST_NULL: {\n                            if (sp >= stack_cap) return VM_STATE_EXCEPTION;\n                            stack[sp++].l = NULL;\n                            break;\n                        }\n                        case VM_OP_LOAD_LOCAL: {\n                            uint8_t r = *pc++;\n                            if ((int)r >= local_count || sp >= stack_cap) { aide_vm_last_reason = ((int)r >= local_count) ? 30u : 31u; aide_vm_last_mid = r; aide_vm_last_argc = (uint32_t)local_count; return VM_STATE_EXCEPTION; }\n                            stack[sp++] = locals[r];\n                            break;\n                        }\n                        case VM_OP_STORE_LOCAL: {\n                            uint8_t r = *pc++;\n                            if ((int)r >= local_count || sp <= 0) { aide_vm_last_reason = ((int)r >= local_count) ? 32u : 33u; aide_vm_last_mid = r; aide_vm_last_argc = (uint32_t)local_count; return VM_STATE_EXCEPTION; }\n                            locals[r] = stack[--sp];\n                            break;\n                        }\n                        case VM_OP_IINC: {\n                            uint8_t r = *pc++;\n                            int16_t inc = vm_read_i16(pc); pc += 2;\n                            if ((int)r >= local_count) { aide_vm_last_reason = 34u; aide_vm_last_mid = r; aide_vm_last_argc = (uint32_t)local_count; return VM_STATE_EXCEPTION; }\n                            locals[r].i += (jint)inc;\n                            break;\n                        }\n                        case VM_OP_POP_N: {\n                            uint8_t n = *pc++;\n                            if (sp < (int)n) return VM_STATE_EXCEPTION;\n                            sp -= (int)n;\n                            break;\n                        }\n                        case VM_OP_DUP: {\n                            if (sp < 1 || sp >= stack_cap) return VM_STATE_EXCEPTION;\n                            stack[sp] = stack[sp - 1];\n                            sp++;\n                            break;\n                        }\n                        case VM_OP_DUP_X1: {\n                            if (sp < 2 || sp >= stack_cap) return VM_STATE_EXCEPTION;\n                            StackValue v1 = stack[sp - 1], v2 = stack[sp - 2];\n                            stack[sp - 2] = v1;\n                            stack[sp - 1] = v2;\n                            stack[sp++] = v1;\n                            break;\n                        }\n                        case VM_OP_DUP_X2: {\n                            uint8_t f = *pc++;\n                            if (f == 0) { if (sp < 3 || sp >= stack_cap) return VM_STATE_EXCEPTION; StackValue v1=stack[sp-1], v2=stack[sp-2], v3=stack[sp-3]; stack[sp-3]=v1; stack[sp-2]=v3; stack[sp-1]=v2; stack[sp++]=v1; }\n                            else if (f == 1) { if (sp < 2 || sp >= stack_cap) return VM_STATE_EXCEPTION; StackValue v1=stack[sp-1], v2=stack[sp-2]; stack[sp-2]=v1; stack[sp-1]=v2; stack[sp++]=v1; }\n                            else return VM_STATE_EXCEPTION;\n                            break;\n                        }\n                        case VM_OP_DUP2: {\n                            uint8_t f = *pc++;\n                            if (f == 0) { if (sp < 2 || sp + 2 > stack_cap) return VM_STATE_EXCEPTION; StackValue v1=stack[sp-1], v2=stack[sp-2]; stack[sp++]=v2; stack[sp++]=v1; }\n                            else if (f == 1) { if (sp < 1 || sp >= stack_cap) return VM_STATE_EXCEPTION; stack[sp]=stack[sp-1]; sp++; }\n                            else return VM_STATE_EXCEPTION;\n                            break;\n                        }\n                        case VM_OP_DUP2_X1: {\n                            uint8_t f = *pc++;\n                            if (f == 0) { if (sp < 3 || sp + 2 > stack_cap) return VM_STATE_EXCEPTION; StackValue v1=stack[sp-1], v2=stack[sp-2], v3=stack[sp-3]; stack[sp-3]=v2; stack[sp-2]=v1; stack[sp-1]=v3; stack[sp++]=v2; stack[sp++]=v1; }\n                            else if (f == 1) { if (sp < 2 || sp >= stack_cap) return VM_STATE_EXCEPTION; StackValue v1=stack[sp-1], v2=stack[sp-2]; stack[sp-2]=v1; stack[sp-1]=v2; stack[sp++]=v1; }\n                            else return VM_STATE_EXCEPTION;\n                            break;\n                        }\n                        case VM_OP_DUP2_X2: {\n                            uint8_t f = *pc++;\n                            if (f == 0) { if (sp < 4 || sp + 2 > stack_cap) return VM_STATE_EXCEPTION; StackValue v1=stack[sp-1], v2=stack[sp-2], v3=stack[sp-3], v4=stack[sp-4]; stack[sp-4]=v2; stack[sp-3]=v1; stack[sp-2]=v4; stack[sp-1]=v3; stack[sp++]=v2; stack[sp++]=v1; }\n                            else if (f == 1) { if (sp < 3 || sp + 2 > stack_cap) return VM_STATE_EXCEPTION; StackValue v1=stack[sp-1], v2=stack[sp-2], v3=stack[sp-3]; stack[sp-3]=v2; stack[sp-2]=v1; stack[sp-1]=v3; stack[sp++]=v2; stack[sp++]=v1; }\n                            else if (f == 2) { if (sp < 3 || sp >= stack_cap) return VM_STATE_EXCEPTION; StackValue v1=stack[sp-1], v2=stack[sp-2], v3=stack[sp-3]; stack[sp-3]=v1; stack[sp-2]=v3; stack[sp-1]=v2; stack[sp++]=v1; }\n                            else if (f == 3) { if (sp < 2 || sp >= stack_cap) return VM_STATE_EXCEPTION; StackValue v1=stack[sp-1], v2=stack[sp-2]; stack[sp-2]=v1; stack[sp-1]=v2; stack[sp++]=v1; }\n                            else return VM_STATE_EXCEPTION;\n                            break;\n                        }\n                        case VM_OP_SWAP: {\n                            if (sp < 2) return VM_STATE_EXCEPTION;\n                            StackValue t = stack[sp - 1];\n                            stack[sp - 1] = stack[sp - 2];\n                            stack[sp - 2] = t;\n                            break;\n                        }\n\n                        case VM_OP_IADD:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].i = stack[sp-1].i + stack[sp].i; break; }\n                        case VM_OP_ISUB:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].i = stack[sp-1].i - stack[sp].i; break; }\n                        case VM_OP_IMUL:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].i = stack[sp-1].i * stack[sp].i; break; }\n                        case VM_OP_IDIV:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; jint a=stack[sp-1].i,b=stack[sp].i; if (b == 0) { vm_throw_arith(env, \"/ by zero\"); VM_HANDLE_PENDING_OR_RETURN(); break; } stack[sp-1].i = (a == (jint)0x80000000 && b == -1) ? a : (a / b); break; }\n                        case VM_OP_IREM:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; jint a=stack[sp-1].i,b=stack[sp].i; if (b == 0) { vm_throw_arith(env, \"/ by zero\"); VM_HANDLE_PENDING_OR_RETURN(); break; } stack[sp-1].i = (a == (jint)0x80000000 && b == -1) ? 0 : (a % b); break; }\n                        case VM_OP_IAND:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].i = stack[sp-1].i & stack[sp].i; break; }\n                        case VM_OP_IOR:   { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].i = stack[sp-1].i | stack[sp].i; break; }\n                        case VM_OP_IXOR:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].i = stack[sp-1].i ^ stack[sp].i; break; }\n                        case VM_OP_ISHL:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].i = stack[sp-1].i << (stack[sp].i & 0x1F); break; }\n                        case VM_OP_ISHR:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].i = stack[sp-1].i >> (stack[sp].i & 0x1F); break; }\n                        case VM_OP_IUSHR: { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].i = (jint)((uint32_t)stack[sp-1].i >> (stack[sp].i & 0x1F)); break; }\n                        case VM_OP_INEG:  { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].i = -stack[sp-1].i; break; }\n\n                        case VM_OP_LADD:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].j = stack[sp-1].j + stack[sp].j; break; }\n                        case VM_OP_LSUB:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].j = stack[sp-1].j - stack[sp].j; break; }\n                        case VM_OP_LMUL:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].j = stack[sp-1].j * stack[sp].j; break; }\n                        case VM_OP_LDIV:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; jlong a=stack[sp-1].j,b=stack[sp].j; if (b == 0) { vm_throw_arith(env, \"/ by zero\"); VM_HANDLE_PENDING_OR_RETURN(); break; } stack[sp-1].j = (a == (jlong)0x8000000000000000ULL && b == -1) ? a : (a / b); break; }\n                        case VM_OP_LREM:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; jlong a=stack[sp-1].j,b=stack[sp].j; if (b == 0) { vm_throw_arith(env, \"/ by zero\"); VM_HANDLE_PENDING_OR_RETURN(); break; } stack[sp-1].j = (a == (jlong)0x8000000000000000ULL && b == -1) ? 0 : (a % b); break; }\n                        case VM_OP_LAND:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].j = stack[sp-1].j & stack[sp].j; break; }\n                        case VM_OP_LOR:   { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].j = stack[sp-1].j | stack[sp].j; break; }\n                        case VM_OP_LXOR:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].j = stack[sp-1].j ^ stack[sp].j; break; }\n                        case VM_OP_LSHL:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].j = stack[sp-1].j << (stack[sp].i & 0x3F); break; }\n                        case VM_OP_LSHR:  { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].j = stack[sp-1].j >> (stack[sp].i & 0x3F); break; }\n                        case VM_OP_LUSHR: { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].j = (jlong)((uint64_t)stack[sp-1].j >> (stack[sp].i & 0x3F)); break; }\n                        case VM_OP_LNEG:  { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].j = -stack[sp-1].j; break; }\n\n                        case VM_OP_FADD: { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].f = stack[sp-1].f + stack[sp].f; break; }\n                        case VM_OP_FSUB: { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].f = stack[sp-1].f - stack[sp].f; break; }\n                        case VM_OP_FMUL: { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].f = stack[sp-1].f * stack[sp].f; break; }\n                        case VM_OP_FDIV: { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].f = stack[sp-1].f / stack[sp].f; break; }\n                        case VM_OP_FREM: { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].f = (jfloat)fmod(stack[sp-1].f, stack[sp].f); break; }\n                        case VM_OP_FNEG: { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].f = -stack[sp-1].f; break; }\n\n                        case VM_OP_DADD: { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].d = stack[sp-1].d + stack[sp].d; break; }\n                        case VM_OP_DSUB: { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].d = stack[sp-1].d - stack[sp].d; break; }\n                        case VM_OP_DMUL: { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].d = stack[sp-1].d * stack[sp].d; break; }\n                        case VM_OP_DDIV: { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].d = stack[sp-1].d / stack[sp].d; break; }\n                        case VM_OP_DREM: { if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].d = fmod(stack[sp-1].d, stack[sp].d); break; }\n                        case VM_OP_DNEG: { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].d = -stack[sp-1].d; break; }\n\n                        case VM_OP_LCMP: {\n                            if (sp < 2) return VM_STATE_EXCEPTION;\n                            sp--;\n                            jlong x = stack[sp-1].j, y = stack[sp].j;\n                            stack[sp-1].i = x > y ? 1 : (x == y ? 0 : -1);\n                            break;\n                        }\n                        case VM_OP_FCMPL: case VM_OP_FCMPG: {\n                            if (sp < 2) return VM_STATE_EXCEPTION;\n                            sp--;\n                            jfloat x = stack[sp-1].f, y = stack[sp].f;\n                            if (x > y) stack[sp-1].i = 1;\n                            else if (x == y) stack[sp-1].i = 0;\n                            else if (x < y) stack[sp-1].i = -1;\n                            else stack[sp-1].i = (op == VM_OP_FCMPG) ? 1 : -1;\n                            break;\n                        }\n                        case VM_OP_DCMPL: case VM_OP_DCMPG: {\n                            if (sp < 2) return VM_STATE_EXCEPTION;\n                            sp--;\n                            jdouble x = stack[sp-1].d, y = stack[sp].d;\n                            if (x > y) stack[sp-1].i = 1;\n                            else if (x == y) stack[sp-1].i = 0;\n                            else if (x < y) stack[sp-1].i = -1;\n                            else stack[sp-1].i = (op == VM_OP_DCMPG) ? 1 : -1;\n                            break;\n                        }\n\n                        case VM_OP_I2L: { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].j = (jlong)stack[sp-1].i; break; }\n                        case VM_OP_I2F: { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].f = (jfloat)stack[sp-1].i; break; }\n                        case VM_OP_I2D: { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].d = (jdouble)stack[sp-1].i; break; }\n                        case VM_OP_L2I: { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].i = (jint)stack[sp-1].j; break; }\n                        case VM_OP_L2F: { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].f = (jfloat)stack[sp-1].j; break; }\n                        case VM_OP_L2D: { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].d = (jdouble)stack[sp-1].j; break; }\n                        case VM_OP_F2I: { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].i = (jint)stack[sp-1].f; break; }\n                        case VM_OP_F2L: { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].j = (jlong)stack[sp-1].f; break; }\n                        case VM_OP_F2D: { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].d = (jdouble)stack[sp-1].f; break; }\n                        case VM_OP_D2I: { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].i = (jint)stack[sp-1].d; break; }\n                        case VM_OP_D2L: { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].j = (jlong)stack[sp-1].d; break; }\n                        case VM_OP_D2F: { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].f = (jfloat)stack[sp-1].d; break; }\n                        case VM_OP_I2B: { if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].i = (jint)(jbyte)stack[sp-1].i; break; }\n";

    private VmDispatcherSourceEmitter() {
    }

    private static String emitDispatcherTickContext(String text, long value, long valueAlt) {
        return "    uint8_t " + text + "_ctx[256];\n    memset(" + text + "_ctx, 0, sizeof(" + text + "_ctx));\n    #define aide_vm_noise (*(uint64_t*)(" + text + "_ctx + 0))\n    #define aide_dispatch_tick (*(uint32_t*)(" + text + "_ctx + 12))\n    #define cm_i32_b (*(jint*)(" + text + "_ctx + 24))\n    #define cm_i32_a (*(jint*)(" + text + "_ctx + 36))\n    #define aide_stack_key (*(uint64_t*)(" + text + "_ctx + 48))\n    #define cm_i64_t (*(jlong*)(" + text + "_ctx + 64))\n    #define sp (*(int*)(" + text + "_ctx + 80))\n    #define cm_i64_a (*(jlong*)(" + text + "_ctx + 88))\n    #define cm_i32_t (*(jint*)(" + text + "_ctx + 96))\n    #define cm_i64_b (*(jlong*)(" + text + "_ctx + 104))\n    #define vm_state (*(int*)(" + text + "_ctx + 120))\n    #define aide_key_chain (*(uint64_t*)(" + text + "_ctx + 128))\n    #define vf (*(uint32_t*)(" + text + "_ctx + 144))\n    #define aide_path_hash (*(uint64_t*)(" + text + "_ctx + 152))\n    #define pc (*(const uint8_t **)(" + text + "_ctx + 168))\n    ((void)" + text + "_ctx);\n";
    }

    public static String renderDispatcherBody(String text, OpcodePermutationTable opcodePermutationTable, VmDispatcherSourceEmitter.MethodDispatchMetadata methodDispatchMetadata, boolean flag, long seed, int count) {
        return renderDispatcherBodyWithMask(text, opcodePermutationTable, methodDispatchMetadata, flag, seed, count, null);
    }

    private static List<String> createEmptyStringList(List<String> items, long value) {
        return new java.util.ArrayList<>();
    }

    private static List<VmDispatcherSourceEmitter.VmHandlerTemplate> buildHandlerTemplates(OpcodePermutationTable opcodePermutationTable, boolean flag, String text) {
        return buildHandlerTemplatesWithMask(opcodePermutationTable, flag, text, null);
    }

    private static String emitMbaXor(int count, String text, String textAlt) {
        return "(" + text + " - (" + text + " ^ 0ull))";
    }

    private static String emitDispatcherContextUndefs() {
        return "#undef pc\n#undef sp\n#undef vm_state\n#undef vf\n#undef aide_vm_noise\n#undef aide_path_hash\n#undef aide_stack_key\n#undef aide_key_chain\n#undef aide_dispatch_tick\n#undef cm_i32_a\n#undef cm_i32_b\n#undef cm_i32_t\n#undef cm_i64_a\n#undef cm_i64_b\n#undef cm_i64_t\n\n";
    }

    private static String emitMbaAdd(int count, String text, String textAlt) {
        return "((" + text + " & 0xFFFFFFFFull) * " + text + " + ((" + text + " >> 32) * " + text + " << 32))";
    }

    private static String emitMbaSubZero(int count, String text) {
        return "(0u - " + text + ")";
    }

    private static String renderVmOperandDecoder(String fn, long opSeed, int opMode) {
        String seedHex = String.format("0x%016XULL", opSeed);
        String body;
        switch (opMode & 3) {
            case 0:
                body = "    uint8_t x = (uint8_t)(*p - add);\n"
                        + "    x = (uint8_t)((x >> rot) | (x << (8u - rot)));\n"
                        + "    return (uint8_t)(x ^ mask);\n";
                break;
            case 1:
                body = "    uint8_t x = (uint8_t)((*p - add) ^ mask);\n"
                        + "    return (uint8_t)(x - salt);\n";
                break;
            case 2:
                body = "    uint8_t x = (uint8_t)((*p ^ mask) - add);\n"
                        + "    return (uint8_t)(x ^ salt);\n";
                break;
            default:
                body = "    uint8_t x = (uint8_t)(*p ^ mask);\n"
                        + "    x = (uint8_t)(x - add);\n"
                        + "    return (uint8_t)((x >> rot) | (x << (8u - rot)));\n";
                break;
        }
        return "static inline uint8_t " + fn + "_op_mask(uint64_t seed, uint32_t off, uint32_t index, uint32_t width) {\n"
                + "    uint64_t z = seed ^ ((uint64_t)off * 0x9E3779B185EBCA87ULL) ^ ((uint64_t)index * 0xC2B2AE3D27D4EB4FULL) ^ ((uint64_t)width * 0x165667B19E3779F9ULL);\n"
                + "    z ^= z >> 33; z *= 0xFF51AFD7ED558CCDULL; z ^= z >> 29;\n"
                + "    return (uint8_t)z;\n"
                + "}\n"
                + "static inline uint8_t " + fn + "_op_add(uint64_t seed, uint32_t off, uint32_t index, uint32_t width) {\n"
                + "    uint64_t z = seed + ((uint64_t)off * 0xD6E8FEB86659FD93ULL) + ((uint64_t)(index + 1u) * 0xA5A5A5A5A5A5A5A5ULL) + width;\n"
                + "    z ^= z >> 32; z *= 0x94D049BB133111EBULL; z ^= z >> 31;\n"
                + "    return (uint8_t)z;\n"
                + "}\n"
                + "static inline uint8_t " + fn + "_op_salt(uint64_t seed, uint32_t off, uint32_t index, uint32_t width) {\n"
                + "    uint64_t z = (seed << 7) ^ (seed >> 11) ^ ((uint64_t)off * 0xBF58476D1CE4E5B9ULL) ^ ((uint64_t)(index + width) * 0xD1342543DE82EF95ULL);\n"
                + "    z ^= z >> 30; z *= 0xBF58476D1CE4E5B9ULL; z ^= z >> 27;\n"
                + "    return (uint8_t)z;\n"
                + "}\n"
                + "static inline uint8_t " + fn + "_opcode_mask(uint64_t seed, uint32_t off) {\n"
                + "    uint32_t r = off & 63u;\n"
                + "    uint64_t rot = r == 0u ? seed : ((seed << r) | (seed >> (64u - r)));\n"
                + "    uint64_t z = seed ^ ((uint64_t)off * 0xA24BAED4963EE407ULL) ^ rot;\n"
                + "    z ^= z >> 30; z *= 0xBF58476D1CE4E5B9ULL; z ^= z >> 27;\n"
                + "    return (uint8_t)z;\n"
                + "}\n"
                + "static inline uint8_t " + fn + "_op_opcode(const uint8_t *bc, const uint8_t *p) {\n"
                + "    uint32_t off = (uint32_t)(p - bc);\n"
                + "    uint64_t seed = " + seedHex + ";\n"
                + "    return (uint8_t)(*p ^ " + fn + "_opcode_mask(seed, off));\n"
                + "}\n"
                + "static inline uint8_t " + fn + "_op_opcode_vf(const uint8_t *bc, const uint8_t *p, uint32_t vf, uint32_t tick) {\n"
                + "    (void)vf; (void)tick;\n"
                + "    return " + fn + "_op_opcode(bc, p);\n"
                + "}\n"
                + "static inline uint8_t " + fn + "_op_u8(const uint8_t *bc, const uint8_t *p, uint32_t index, uint32_t width) {\n"
                + "    uint32_t off = (uint32_t)(p - bc);\n"
                + "    uint32_t rot = ((off + index * 3u + width * 5u) & 7u) + 1u;\n"
                + "    uint8_t mask = " + fn + "_op_mask(" + seedHex + ", off, index, width);\n"
                + "    uint8_t add = " + fn + "_op_add(" + seedHex + ", off, index, width);\n"
                + "    uint8_t salt = " + fn + "_op_salt(" + seedHex + ", off, index, width);\n"
                + body
                + "}\n"
                + "static inline uint16_t " + fn + "_op_u16(const uint8_t *bc, const uint8_t *p) {\n"
                + "    return ((uint16_t)" + fn + "_op_u8(bc, p, 0u, 2u) << 8) | (uint16_t)" + fn + "_op_u8(bc, p + 1, 1u, 2u);\n"
                + "}\n"
                + "static inline int16_t " + fn + "_op_i16(const uint8_t *bc, const uint8_t *p) { return (int16_t)" + fn + "_op_u16(bc, p); }\n"
                + "static inline int32_t " + fn + "_op_i32(const uint8_t *bc, const uint8_t *p) {\n"
                + "    return (int32_t)(((uint32_t)" + fn + "_op_u8(bc, p, 0u, 4u) << 24) | ((uint32_t)" + fn + "_op_u8(bc, p + 1, 1u, 4u) << 16) | ((uint32_t)" + fn + "_op_u8(bc, p + 2, 2u, 4u) << 8) | (uint32_t)" + fn + "_op_u8(bc, p + 3, 3u, 4u));\n"
                + "}\n"
                + "static inline int64_t " + fn + "_op_i64(const uint8_t *bc, const uint8_t *p) {\n"
                + "    return (int64_t)(((uint64_t)" + fn + "_op_u8(bc, p, 0u, 8u) << 56) | ((uint64_t)" + fn + "_op_u8(bc, p + 1, 1u, 8u) << 48) | ((uint64_t)" + fn + "_op_u8(bc, p + 2, 2u, 8u) << 40) | ((uint64_t)" + fn + "_op_u8(bc, p + 3, 3u, 8u) << 32) | ((uint64_t)" + fn + "_op_u8(bc, p + 4, 4u, 8u) << 24) | ((uint64_t)" + fn + "_op_u8(bc, p + 5, 5u, 8u) << 16) | ((uint64_t)" + fn + "_op_u8(bc, p + 6, 6u, 8u) << 8) | (uint64_t)" + fn + "_op_u8(bc, p + 7, 7u, 8u));\n"
                + "}\n"
                + "static inline float " + fn + "_op_f32(const uint8_t *bc, const uint8_t *p) { uint32_t u = (uint32_t)" + fn + "_op_i32(bc, p); float f; memcpy(&f, &u, 4); return f; }\n"
                + "static inline double " + fn + "_op_f64(const uint8_t *bc, const uint8_t *p) { uint64_t u = (uint64_t)" + fn + "_op_i64(bc, p); double d; memcpy(&d, &u, 8); return d; }\n\n";
    }

    private static String renderCtxLayout(String fn, long seed, long seedAlt) {
        java.util.ArrayList<VmDispatcherSourceEmitter.CtxStructField> fields = new java.util.ArrayList<>(15);
        fields.add(new VmDispatcherSourceEmitter.CtxStructField("pc", "const uint8_t *", 8));
        fields.add(new VmDispatcherSourceEmitter.CtxStructField("sp", "int", 4));
        fields.add(new VmDispatcherSourceEmitter.CtxStructField("vm_state", "int", 4));
        fields.add(new VmDispatcherSourceEmitter.CtxStructField("vf", "uint32_t", 4));
        fields.add(new VmDispatcherSourceEmitter.CtxStructField("aide_vm_noise", "uint64_t", 8));
        fields.add(new VmDispatcherSourceEmitter.CtxStructField("aide_path_hash", "uint64_t", 8));
        fields.add(new VmDispatcherSourceEmitter.CtxStructField("aide_stack_key", "uint64_t", 8));
        fields.add(new VmDispatcherSourceEmitter.CtxStructField("aide_key_chain", "uint64_t", 8));
        fields.add(new VmDispatcherSourceEmitter.CtxStructField("aide_dispatch_tick", "uint32_t", 4));
        fields.add(new VmDispatcherSourceEmitter.CtxStructField("cm_i32_a", "jint", 4));
        fields.add(new VmDispatcherSourceEmitter.CtxStructField("cm_i32_b", "jint", 4));
        fields.add(new VmDispatcherSourceEmitter.CtxStructField("cm_i32_t", "jint", 4));
        fields.add(new VmDispatcherSourceEmitter.CtxStructField("cm_i64_a", "jlong", 8));
        fields.add(new VmDispatcherSourceEmitter.CtxStructField("cm_i64_b", "jlong", 8));
        fields.add(new VmDispatcherSourceEmitter.CtxStructField("cm_i64_t", "jlong", 8));
        long st = finalizeSplitMixWord(seed ^ seedAlt ^ -4577312986867832923L);
        for (int i = fields.size() - 1; i >= 1; i--) {
            st = finalizeSplitMixWord(st + (long) i * -7046029254386353131L);
            int j = (int) Math.floorMod(st, (long) i + 1L);
            java.util.Collections.swap(fields, i, j);
        }
        StringBuilder sb = new StringBuilder();
        sb.append("    uint8_t ").append(fn).append("_ctx[256];\n");
        sb.append("    memset(").append(fn).append("_ctx, 0, sizeof(").append(fn).append("_ctx));\n");
        int off = 0;
        for (int idx = 0; idx < fields.size(); idx++) {
            VmDispatcherSourceEmitter.CtxStructField f = fields.get(idx);
            st = finalizeSplitMixWord(st ^ ((long) idx << 32) ^ (long) f.name().hashCode());
            off += (int) (st & 7L);
            int align = Math.min(f.size(), 8);
            if (off % align != 0) {
                off += align - (off % align);
            }
            sb.append("    #define ").append(f.name()).append(" (*(").append(f.type()).append("*)(")
                    .append(fn).append("_ctx + ").append(off).append("))\n");
            off += f.size();
        }
        sb.append("    ((void)").append(fn).append("_ctx);\n");
        return sb.toString();
    }

    private static String renderThreadedDispatcher(String text, OpcodePermutationTable opcodePermutationTable, VmDispatcherSourceEmitter.MethodDispatchMetadata methodDispatchMetadata, boolean flag, long seed, int offset) {
        long seedAlt = opcodePermutationTable.getPrimarySeed();
        long seedNext = opcodePermutationTable.getSecondarySeed();
        long s = seedAlt ^ seedNext;
        boolean hasBlob = (methodDispatchMetadata != null);
        StringBuilder sb = new StringBuilder(32768);
        sb.append("\n// ===== threaded VM dispatcher : ").append(text).append(" =====\n")
                .append("#if defined(__GNUC__) && !defined(__clang__)\n")
                .append("#pragma GCC diagnostic push\n")
                .append("#pragma GCC diagnostic ignored \"-Wpedantic\"\n")
                .append("#endif\n");
        if (hasBlob) {
            sb.append(renderEncryptedBytecodeTable(methodDispatchMetadata, false));
        }
        sb.append(renderVmOperandDecoder(text, seed, offset));
        sb.append(renderCTypeHelper(text + "_op"));
        sb.append("__attribute__((noinline, hot)) static int ").append(text).append("(JNIEnv *env, jobject thiz,\n")
                .append("           const uint8_t *bc, uint32_t bc_len,\n")
                .append("           StackValue *locals, int local_count,\n")
                .append("           StackValue *stack, int stack_cap,\n")
                .append("           vmp_bridge_fn *bridges, int bridge_count,\n")
                .append("           vmp_static_field_ref *static_fields, int static_field_count,\n")
                .append("           vmp_static_field_ref *instance_fields, int instance_field_count,\n")
                .append("           vmp_method_ref *method_refs, int method_ref_count,\n")
                .append("           const vmp_ex_entry *ex_table, int ex_table_count,\n")
                .append("           const char **ex_types, int ex_type_count,\n")
                .append("           int method_variant_id,\n")
                .append("           StackValue *out_ret) {\n")
                .append("    void (*aide_vmp_bc_release)(void) = NULL;\n");
        if (hasBlob) {
            int blen = methodDispatchMetadata.rawBytes.length;
            sb.append("    (void)bc;\n")
                    .append("    aide_vmp_bc_release = ").append(methodDispatchMetadata.nameOrTagTertiary).append("_release;\n")
                    .append("    const uint8_t *aide_vmp_cached_bc = NULL;\n")
                    .append("    if (").append(methodDispatchMetadata.nameOrTagTertiary).append("_cached_ptr(&aide_vmp_cached_bc) != 0) {\n")
                    .append("        aide_vm_last_reason = 43u; aide_vm_last_mid = bc_len; aide_vm_last_argc = ").append(blen).append("u;\n")
                    .append("        aide_vmp_bc_release();\n")
                    .append("        return VM_STATE_EXCEPTION;\n")
                    .append("    }\n")
                    .append("    bc = aide_vmp_cached_bc;\n")
                    .append("    bc_len = ").append(blen).append(";\n");
        }
        long initNoise = finalizeSplitMixWord(s ^ 8796040305761435870L);
        long initKeyChain = finalizeSplitMixWord(s ^ -6245369744601490593L);
        long vpeSeed = finalizeSplitMixWord(s ^ 6219547266547012656L);
        long canarySeed = finalizeSplitMixWord(vpeSeed ^ 18930627798784257L);
        sb.append("    const uint8_t *pc = bc;\n")
                .append("    int sp = 0;\n")
                .append("    int vm_state = VM_STATE_OK;\n")
                .append("    aide_vm_shadow_array shadow_arrays[16];\n")
                .append("    for (int _sai = 0; _sai < 16; _sai++) aide_vm_shadow_init(&shadow_arrays[_sai]);\n")
                .append("    uint32_t vf = 0xA5C35A1Fu;\n")
                .append("    jint cm_i32_a = 0, cm_i32_b = 0, cm_i32_t = 0;\n")
                .append("    jlong cm_i64_a = 0, cm_i64_b = 0, cm_i64_t = 0;\n")
                .append("    uint64_t aide_vm_noise = ").append(String.format("0x%016XULL", initNoise)).append(";\n")
                .append("    uint64_t aide_path_hash = aide_vm_noise ^ 0xC13FA9A902A6328FULL;\n")
                .append("    uint64_t aide_stack_key = ((uint64_t)bc_len << 32) ^ aide_path_hash ^ 0x9E3779B97F4A7C15ULL;\n")
                .append("    uint32_t aide_dispatch_tick = 0;\n")
                .append("    uint64_t aide_key_chain = ").append(String.format("0x%016XULL", initKeyChain)).append(";\n")
                .append("    uint32_t aide_path_sig = (uint32_t)(aide_key_chain ^ (aide_key_chain >> 32)) ^ bc_len;\n");
        if (flag) {
            sb.append("    nbsp_perop_reset();\n");
        }
        sb.append("    chimera_vpe_ctx aide_vpe_ctx;\n")
                .append("    chimera_vpe_init(&aide_vpe_ctx, (void*)&&").append(text).append("_dispatch, 0x10000u, ")
                .append(String.format("0x%016XULL", vpeSeed)).append(", CHIMERA_VPE_PROFILE);\n")
                .append("    chimera_vpe_canary vpe_canary;\n")
                .append("    chimera_vpe_canary_plant(&vpe_canary, (void*)&aide_vpe_ctx, ")
                .append(String.format("0x%016XULL", canarySeed)).append(");\n")
                .append("    (void)thiz;\n\n");
        List<VmDispatcherSourceEmitter.VmHandlerTemplate> cases = buildHandlerTemplatesWithMask(opcodePermutationTable, hasBlob, text + "_op", null);
        int xorMask = (int) (finalizeSplitMixWord(s ^ 5494745885769482562L) & 255L);
        for (int q = 0; q < 4; q++) {
            sb.append("    static const void* ").append(text).append("_q").append(q).append("[64] = {\n");
            for (int i = 0; i < 64; i++) {
                if ((i & 7) == 0) {
                    sb.append("        ");
                }
                int wire = ((q * 64) + i) ^ xorMask;
                if (opcodePermutationTable.decodeWireOpcode(wire) != -1) {
                    sb.append("&&").append(text).append("_h_").append(String.format("%02X", wire));
                } else {
                    sb.append("&&").append(text).append("_trap");
                }
                if (i < 63) {
                    sb.append(", ");
                }
                if ((i & 7) == 7) {
                    sb.append('\n');
                }
            }
            sb.append("    };\n");
        }
        sb.append("\n    ").append(text).append("_dispatch:\n")
                .append("    if (pc < bc || (uint32_t)(pc - bc) >= bc_len) {\n")
                .append("        aide_vm_last_reason = 40u; aide_vm_last_mid = (uint32_t)(pc - bc); aide_vm_last_argc = bc_len; aide_vm_last_sp = (uint32_t)sp;\n")
                .append("        log_debug(\"[VM] PC oob\\n\");\n")
                .append("        aide_vm_shadow_sync_all(env, shadow_arrays, 16);\n");
        if (hasBlob) {
            sb.append("        if (aide_vmp_bc_release != NULL) aide_vmp_bc_release();\n");
        }
        String blobFlag = hasBlob ? "1" : "0";
        sb.append("        return VM_STATE_EXCEPTION;\n")
                .append("    }\n")
                .append("    const uint8_t *op_pc = pc;\n")
                .append("    uint8_t op = ").append(text).append("_op_opcode(bc, op_pc);\n")
                .append("    pc++;\n")
                .append("    vf ^= ((uint32_t)op * 0x45D9F3Bu) ^ ((uint32_t)(pc - bc) << 7);\n")
                .append("    vf = (vf << 5) | (vf >> 27);\n")
                .append("    aide_vm_noise ^= ((uint64_t)(op ^ (uint8_t)vf) << ((aide_dispatch_tick & 7u) * 8u)) + 0x9E3779B97F4A7C15ULL;\n")
                .append("    aide_vm_noise = (aide_vm_noise << 9) | (aide_vm_noise >> 55);\n")
                .append("    aide_path_hash ^= aide_vm_noise + (((uint64_t)op << 40) ^ ((uint64_t)(pc - bc) << 8) ^ (uint64_t)(uint32_t)sp);\n")
                .append("    aide_path_hash = (aide_path_hash << 11) | (aide_path_hash >> 53);\n")
                .append("    aide_stack_key ^= aide_path_hash + ((uint64_t)(uint32_t)sp << 17) + ((uint64_t)vf << 1);\n")
                .append("    aide_key_chain ^= aide_stack_key + (((uint64_t)op << 32) | (uint64_t)(uint32_t)(pc - bc));\n")
                .append("    aide_key_chain = (aide_key_chain << 7) | (aide_key_chain >> 57);\n")
                .append("    if (((aide_dispatch_tick + (uint32_t)op) & 511u) == 0u && ((aide_stack_key ^ aide_path_hash ^ aide_vm_noise ^ aide_key_chain) == 0u)) { aide_vm_last_reason = 44u; return VM_STATE_EXCEPTION; }\n")
                .append("    aide_dispatch_tick++;\n")
                .append("    if ((aide_dispatch_tick & 255u) == 0u) {\n")
                .append("        uint64_t _vpe_regs[4] = { aide_vm_noise, aide_path_hash, aide_stack_key, aide_key_chain };\n")
                .append("        int _vpe_rc = chimera_vpe_gate(&aide_vpe_ctx, (void*)bc, bc_len, _vpe_regs, 4, &chimera_adc_global);\n")
                .append("        if (_vpe_rc < 0) { aide_vm_last_reason = 45u; if (").append(blobFlag).append(") { if (aide_vmp_bc_release != NULL) aide_vmp_bc_release(); } return VM_STATE_EXCEPTION; }\n")
                .append("        aide_vm_noise = _vpe_regs[0]; aide_path_hash = _vpe_regs[1]; aide_stack_key = _vpe_regs[2]; aide_key_chain = _vpe_regs[3];\n")
                .append("    }\n")
                .append("    if ((aide_dispatch_tick & (CHIMERA_RCG_INTERLEAVE - 1u)) == 0u) {\n")
                .append("        int _rcg_rc = chimera_rcg_interleaved_gate(&chimera_rcg_global);\n")
                .append("        if (_rcg_rc < 0) { aide_vm_last_reason = 46u; if (").append(blobFlag).append(") { if (aide_vmp_bc_release != NULL) aide_vmp_bc_release(); } return VM_STATE_EXCEPTION; }\n")
                .append("    }\n");
        if (flag) {
            sb.append("    if ((aide_dispatch_tick & AIDE_VMP_PEROP_SAMPLE_MASK) == 0u && nbsp_perop_check_v(method_variant_id) != 0) {\n")
                    .append("        aide_vm_last_reason = 41u; aide_vm_last_mid = aide_dispatch_tick; aide_vm_last_argc = (uint32_t)sp;\n");
            if (hasBlob) {
                sb.append("        if (aide_vmp_bc_release != NULL) aide_vmp_bc_release();\n");
            }
            sb.append("        return VM_STATE_EXCEPTION;\n")
                    .append("    }\n");
        }
        sb.append("    uint32_t idx = (uint32_t)op;\n")
                .append("    idx ^= ").append(xorMask).append("u;\n")
                .append("    {\n")
                .append("        const void *_target;\n")
                .append("        uint32_t _qi = idx >> 6u;\n")
                .append("        uint32_t _off = idx & 63u;\n")
                .append("        if (_qi == 0u) _target = ").append(text).append("_q0[_off];\n")
                .append("        else if (_qi == 1u) _target = ").append(text).append("_q1[_off];\n")
                .append("        else if (_qi == 2u) _target = ").append(text).append("_q2[_off];\n")
                .append("        else _target = ").append(text).append("_q3[_off];\n")
                .append("        goto *_target;\n")
                .append("    }\n\n");
        for (VmDispatcherSourceEmitter.VmHandlerTemplate c : cases) {
            sb.append("    ").append(text).append("_h_").append(String.format("%02X", c.opcode())).append(": {\n")
                    .append("        ").append(String.join(" ", c.bodyFragments())).append("\n")
                    .append("        goto ").append(text).append("_dispatch;\n")
                    .append("    }\n\n");
        }
        sb.append("    ").append(text).append("_trap:\n")
                .append("    aide_vm_last_reason = 42u; aide_vm_last_mid = (uint32_t)op; aide_vm_last_argc = (uint32_t)sp;\n")
                .append("    log_debug(\"[VM] trap op 0x%02X\\n\", (unsigned)op);\n")
                .append("    aide_vm_shadow_sync_all(env, shadow_arrays, 16);\n");
        if (hasBlob) {
            sb.append("    if (aide_vmp_bc_release != NULL) aide_vmp_bc_release();\n");
        }
        sb.append("    return VM_STATE_EXCEPTION;\n")
                .append("}\n")
                .append("#if defined(__GNUC__) && !defined(__clang__)\n")
                .append("#pragma GCC diagnostic pop\n")
                .append("#endif\n");
        return sb.toString();
    }

    public static String formatOutputTextAlt() {
        return "\n// ==================== Aide Stack VM ====================\n#define VM_STATE_OK         0\n#define VM_STATE_EXCEPTION  1\n\n#define VM_RK_VOID    0\n#define VM_RK_INT     1\n#define VM_RK_LONG    2\n#define VM_RK_FLOAT   3\n#define VM_RK_DOUBLE  4\n#define VM_RK_OBJECT  5\n\n#define VM_OP_IFLT 0x63\n#define VM_OP_CM_REM_I32_AB 0xBF\n#define VM_OP_IASTORE 0x7B\n#define VM_OP_CM_SHR_I32_AB 0xC1\n#define VM_OP_ISHR 0x19\n#define VM_OP_CM_INC_I64_B 0xC9\n#define VM_OP_LAND 0x25\n#define VM_OP_SALOAD 0x7A\n#define VM_OP_CM_NOR_I32_AB 0xB9\n#define VM_OP_NOP 0x00\n#define VM_OP_NOP_EXT 0x0A\n#define VM_OP_CM_SHL_I64_AB 0xD3\n#define VM_OP_CM_MUL_I32_AB 0xBD\n#define VM_OP_INEG 0x1B\n#define VM_OP_IFNULL 0x6F\n#define VM_OP_I2L 0x50\n#define VM_OP_FCMPL 0x41\n#define VM_OP_I2S 0x5E\n#define VM_OP_SASTORE 0x8D\n#define VM_OP_CM_SHR_I64_AB 0xD4\n#define VM_OP_IF_ICMPGT 0x6B\n#define VM_OP_CM_MUL_I64_AB 0xD0\n#define VM_OP_DMUL 0x3A\n#define VM_OP_IFLE 0x66\n#define VM_OP_FRETURN 0x93\n#define VM_OP_IREM 0x14\n#define VM_OP_ISUB 0x11\n#define VM_OP_PUTFIELD 0x9F\n#define VM_OP_GOTO 0x60\n#define VM_OP_F2D 0x58\n#define VM_OP_I2D 0x52\n#define VM_OP_DADD 0x38\n#define VM_OP_IMUL 0x12\n#define VM_OP_DUP_X1 0x0D\n#define VM_OP_LDC_STRING 0xA4\n#define VM_OP_LUSHR 0x2A\n#define VM_OP_CM_NOT_I32_A 0xB3\n#define VM_OP_INSTANCEOF 0x9D\n#define VM_OP_SWAP 0x5F\n#define VM_OP_DUP 0x0C\n#define VM_OP_PUTSTATIC_I 0x82\n#define VM_OP_PUTSTATIC_L 0x84\n#define VM_OP_CONST_NULL 0x05\n#define VM_OP_IF_ICMPEQ 0x67\n#define VM_OP_LMUL 0x22\n#define VM_OP_DUP2_X1 0x3E\n#define VM_OP_FSUB 0x31\n#define VM_OP_INVOKEVIRTUAL 0xA0\n#define VM_OP_LASTORE 0x7C\n#define VM_OP_LREM 0x24\n#define VM_OP_IF_ICMPLE 0x6C\n#define VM_OP_DUP2 0x0F\n#define VM_OP_INVOKESTATIC 0xA2\n#define VM_OP_KEY_MIX 0x0B\n#define VM_OP_CM_USHR_I64_AB 0xD5\n#define VM_OP_CM_REM_I64_AB 0xD2\n#define VM_OP_LDC_CLASS 0xA5\n#define VM_OP_GETSTATIC_A 0x89\n#define VM_OP_IRETURN 0x91\n#define VM_OP_STORE_LOCAL 0x08\n#define VM_OP_IF_ACMPEQ 0x6D\n#define VM_OP_DREM 0x3C\n#define VM_OP_CONST_I32 0x01\n#define VM_OP_LSUB 0x21\n#define VM_OP_AASTORE 0x7F\n#define VM_OP_I2C 0x5D\n#define VM_OP_L2F 0x54\n#define VM_OP_PUTSTATIC_A 0x8A\n#define VM_OP_CM_POP_I64_B 0xC4\n#define VM_OP_GETFIELD 0x9E\n#define VM_OP_CALL_NATIVE 0x80\n#define VM_OP_GETSTATIC_I 0x81\n#define VM_OP_BALOAD 0x78\n#define VM_OP_ARETURN 0x95\n#define VM_OP_IF_ICMPLT 0x69\n#define VM_OP_F2L 0x57\n#define VM_OP_IF_ACMPNE 0x6E\n#define VM_OP_CM_NAND_I64_AB_T 0xCD\n#define VM_OP_FREM 0x34\n#define VM_OP_DUP_X2 0x0E\n#define VM_OP_ANEWARRAY 0x9B\n#define VM_OP_DASTORE 0x7E\n#define VM_OP_FADD 0x30\n#define VM_OP_CM_DIV_I32_AB 0xBE\n#define VM_OP_F2I 0x56\n#define VM_OP_INVOKEINTERFACE 0xA3\n#define VM_OP_DRETURN 0x94\n#define VM_OP_LOAD_LOCAL 0x06\n#define VM_OP_CM_POP_I32_B 0xB1\n#define VM_OP_DALOAD 0x76\n#define VM_OP_GETSTATIC_L 0x83\n#define VM_OP_FMUL 0x32\n#define VM_OP_LOR 0x26\n#define VM_OP_CM_POP_I64_A 0xC3\n#define VM_OP_CM_INC_I32_B 0xB6\n#define VM_OP_CM_NOT_I64_A 0xC6\n#define VM_OP_CASTORE 0x8C\n#define VM_OP_IADD 0x10\n#define VM_OP_LALOAD 0x74\n#define VM_OP_NEW 0x9A\n#define VM_OP_CM_NAND_I64_AB 0xCB\n#define VM_OP_I2B 0x5C\n#define VM_OP_PUTSTATIC_F 0x86\n#define VM_OP_CM_POP_I32_A 0xB0\n#define VM_OP_CM_NAND_I32_AB 0xB8\n#define VM_OP_LOOKUPSWITCH 0x72\n#define VM_OP_CM_ADD_I32_AB 0xB7\n#define VM_OP_CM_NOT_I64_B 0xC7\n#define VM_OP_IDIV 0x13\n#define VM_OP_CM_NAND_I64_AT_A 0xCE\n#define VM_OP_IF_ICMPGE 0x6A\n#define VM_OP_L2I 0x53\n#define VM_OP_LDIV 0x23\n#define VM_OP_LSHL 0x28\n#define VM_OP_CM_NOR_I64_AB 0xCC\n#define VM_OP_FNEG 0x35\n#define VM_OP_IFNE 0x62\n#define VM_OP_IALOAD 0x73\n#define VM_OP_GETSTATIC_F 0x85\n#define VM_OP_CALOAD 0x79\n#define VM_OP_MONITORENTER 0x98\n#define VM_OP_CM_NAND_I32_AT_A 0xBB\n#define VM_OP_LSHR 0x29\n#define VM_OP_DCMPL 0x43\n#define VM_OP_CONST_I64 0x02\n#define VM_OP_MULTIANEWARRAY 0xA6\n#define VM_OP_LRETURN 0x92\n#define VM_OP_LXOR 0x27\n#define VM_OP_FCMPG 0x42\n#define VM_OP_ATHROW 0x96\n#define VM_OP_IFGE 0x64\n#define VM_OP_CM_PUSH_I32_A 0xB2\n#define VM_OP_IFNONNULL 0x70\n#define VM_OP_CM_PUSH_I64_A 0xC5\n#define VM_OP_D2L 0x5A\n#define VM_OP_CM_SHL_I32_AB 0xC0\n#define VM_OP_FALOAD 0x75\n#define VM_OP_EXCEPTION_ENTER 0x97\n#define VM_OP_CM_NAND_I32_AB_T 0xBA\n#define VM_OP_IF_ICMPNE 0x68\n#define VM_OP_TABLESWITCH 0x71\n#define VM_OP_CM_DIV_I64_AB 0xD1\n#define VM_OP_FASTORE 0x7D\n#define VM_OP_LADD 0x20\n#define VM_OP_I2F 0x51\n#define VM_OP_CM_NAND_I32_BT_B 0xBC\n#define VM_OP_IAND 0x15\n#define VM_OP_CONST_F64 0x04\n#define VM_OP_CM_NAND_I64_BT_B 0xCF\n#define VM_OP_CONST_F32 0x03\n#define VM_OP_AALOAD 0x77\n#define VM_OP_POP_N 0x09\n#define VM_OP_DSUB 0x39\n#define VM_OP_MONITOREXIT 0x99\n#define VM_OP_ARRAYLENGTH 0x8E\n#define VM_OP_LNEG 0x2B\n#define VM_OP_DNEG 0x3D\n#define VM_OP_DUP2_X2 0x3F\n#define VM_OP_L2D 0x55\n#define VM_OP_IFEQ 0x61\n#define VM_OP_D2I 0x59\n#define VM_OP_NEWARRAY 0x8F\n#define VM_OP_IOR 0x16\n#define VM_OP_INVOKESPECIAL 0xA1\n#define VM_OP_GETSTATIC_D 0x87\n#define VM_OP_CHECKCAST 0x9C\n#define VM_OP_BASTORE 0x8B\n#define VM_OP_ISHL 0x18\n#define VM_OP_CM_NOT_I32_B 0xB4\n#define VM_OP_CM_INC_I64_A 0xC8\n#define VM_OP_DDIV 0x3B\n#define VM_OP_CM_USHR_I32_AB 0xC2\n#define VM_OP_IFGT 0x65\n#define VM_OP_IXOR 0x17\n#define VM_OP_D2F 0x5B\n#define VM_OP_PUTSTATIC_D 0x88\n#define VM_OP_IINC 0x07\n#define VM_OP_RETURN 0x90\n#define VM_OP_FDIV 0x33\n#define VM_OP_IUSHR 0x1A\n#define VM_OP_CM_ADD_I64_AB 0xCA\n#define VM_OP_DCMPG 0x44\n#define VM_OP_CM_INC_I32_A 0xB5\n#define VM_OP_LCMP 0x40\n\n#ifndef AIDE_VMP_PEROP_SAMPLE_MASK\n#define AIDE_VMP_PEROP_SAMPLE_MASK 127u\n#endif\ntypedef void (*vmp_bridge_fn)(JNIEnv*, jobject, StackValue*, StackValue*, int*, int, int, int*);\ntypedef struct { const char *owner; const char *name; const char *desc; jclass cls; jfieldID fid; } vmp_static_field_ref;\ntypedef struct { const char *owner; const char *name; const char *desc; int opcode; jclass cls; jmethodID mid; } vmp_method_ref;\ntypedef struct { uint16_t start_pc; uint16_t end_pc; uint16_t handler_pc; uint16_t catch_type_idx; } vmp_ex_entry;\nextern uint32_t aide_vm_last_pc;\nextern uint32_t aide_vm_last_op;\nextern uint32_t aide_vm_last_sp;\nextern uint32_t aide_vm_last_reason;\nextern uint32_t aide_vm_last_mid;\nextern uint32_t aide_vm_last_argc;\n// Round 4: API hash resolver (inspired by PacketMir)\n#ifdef _WIN32\n#include <windows.h>\nstatic inline uint32_t aide_api_hash(const char *str) {\n    uint32_t h = 0x811C9DC5u;\n    for (const char *p = str; *p; p++) {\n        char c = *p;\n        if (c >= 'A' && c <= 'Z') c += 32;\n        h ^= (uint32_t)(uint8_t)c;\n        h *= 0x01000193u;\n    }\n    return h;\n}\nstatic void* aide_resolve_api(uint32_t module_hash, uint32_t func_hash) {\n    // Note: PEB walk disabled for Zig compatibility (winternl.h structure mismatch)\n    // Future: could re-enable with custom structure definitions or GetProcAddress fallback\n    return NULL;\n}\n#else\nstatic inline uint32_t aide_api_hash(const char *str) { return 0; }\nstatic void* aide_resolve_api(uint32_t module_hash, uint32_t func_hash) { return NULL; }\n#endif\n\n// Round 5: Enhanced anti-debug helpers\n#ifdef _WIN32\nstatic inline int aide_check_remote_debugger() {\n    BOOL present = FALSE;\n    typedef BOOL (WINAPI *CheckRemoteDebuggerPresent_t)(HANDLE, PBOOL);\n    CheckRemoteDebuggerPresent_t fn = (CheckRemoteDebuggerPresent_t)aide_resolve_api(\n        0x6A4ABC5Bu, 0x8C8B0B61u);  // kernel32.dll, CheckRemoteDebuggerPresent\n    if (fn) fn(GetCurrentProcess(), &present);\n    return present ? 1 : 0;\n}\nstatic inline uint64_t aide_rdtsc_baseline() {\n    #if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)\n    uint32_t hi, lo;\n    __asm__ __volatile__(\"rdtsc\" : \"=a\"(lo), \"=d\"(hi));\n    return ((uint64_t)hi << 32) | lo;\n    #else\n    return 0;\n    #endif\n}\nstatic inline int aide_timing_check(uint64_t *baseline, uint32_t threshold) {\n    uint64_t now = aide_rdtsc_baseline();\n    uint64_t delta = now - *baseline;\n    *baseline = now;\n    return (delta > threshold) ? 1 : 0;\n}\n#else\nstatic inline int aide_check_remote_debugger() { return 0; }\nstatic inline uint64_t aide_rdtsc_baseline() { return 0; }\nstatic inline int aide_timing_check(uint64_t *baseline, uint32_t threshold) { return 0; }\n#endif\nstatic inline uint16_t vm_read_u16(const uint8_t *p) {\n    return ((uint16_t)p[0] << 8) | (uint16_t)p[1];\n}\nstatic inline int16_t vm_read_i16(const uint8_t *p) {\n    return (int16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);\n}\nstatic inline int32_t vm_read_i32(const uint8_t *p) {\n    return (int32_t)(((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)\n                   | ((uint32_t)p[2] << 8)  | (uint32_t)p[3]);\n}\nstatic inline int64_t vm_read_i64(const uint8_t *p) {\n    return (int64_t)(((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48)\n                   | ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32)\n                   | ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16)\n                   | ((uint64_t)p[6] << 8)  | (uint64_t)p[7]);\n}\nstatic inline float vm_read_f32(const uint8_t *p) {\n    uint32_t u = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)\n               | ((uint32_t)p[2] << 8)  | (uint32_t)p[3];\n    float f; memcpy(&f, &u, 4); return f;\n}\nstatic inline double vm_read_f64(const uint8_t *p) {\n    uint64_t u = ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48)\n               | ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32)\n               | ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16)\n               | ((uint64_t)p[6] << 8)  | (uint64_t)p[7];\n    double d; memcpy(&d, &u, 8); return d;\n}\nvoid vm_throw_arith(JNIEnv* env, const char* msg);\ntypedef struct {\n    jarray ref;\n    void *data;\n    jint length;\n    jint elem_size;\n    uint8_t type_tag;\n    uint8_t dirty;\n    jint dirty_lo;\n    jint dirty_hi;\n} aide_vm_shadow_array;\nvoid aide_vm_shadow_init(aide_vm_shadow_array *slot);\nvoid aide_vm_shadow_release(JNIEnv *env, aide_vm_shadow_array *slot);\nvoid aide_vm_shadow_sync_all(JNIEnv *env, aide_vm_shadow_array *slots, int count);\nvoid aide_vm_shadow_sync_preserve_exception(JNIEnv *env, aide_vm_shadow_array *slots, int count);\nint aide_vm_shadow_load(JNIEnv *env, aide_vm_shadow_array *slots, int count, jarray arr, uint8_t type_tag, jint idx, StackValue *out);\nint aide_vm_shadow_store(JNIEnv *env, aide_vm_shadow_array *slots, int count, jarray arr, uint8_t type_tag, jint idx, StackValue value);\nint aide_vm_shadow_length(JNIEnv *env, aide_vm_shadow_array *slots, int count, jarray arr, jint *out);\nint vm_call_method(JNIEnv *env, jobject thiz, vmp_method_ref *method_refs, int method_ref_count,\n                   uint16_t method_id, StackValue *stack, int *sp, int stack_cap);\nint vm_handle_exception_object(JNIEnv *env, const uint8_t *bc, const vmp_ex_entry *ex_table, int ex_table_count,\n                               const char **ex_types, int ex_type_count, uint32_t cur_pc,\n                               jthrowable ex_obj, StackValue *stack, int *sp, const uint8_t **pc);\nint vm_handle_pending_exception(JNIEnv *env, const uint8_t *bc, const vmp_ex_entry *ex_table, int ex_table_count,\n                                const char **ex_types, int ex_type_count, uint32_t cur_pc,\n                                StackValue *stack, int *sp, const uint8_t **pc);\njobject vm_new_multi_array(JNIEnv *env, const char *desc, const jint *dims, int depth, int max_depth);\njclass vm_resolve_class_literal(JNIEnv *env, const char *name);\nint aide_vmp_refill(uint8_t *out, const uint8_t *cipher_a, const uint8_t *cipher_b,\n                    const uint64_t *key_a, const uint64_t *key_b, uint32_t total,\n                    uint64_t salt, uint64_t hash_part_a, uint64_t hash_part_b);\nint vm_run(JNIEnv *env, jobject thiz,\n           const uint8_t *bc, uint32_t bc_len,\n           StackValue *locals, int local_count,\n           StackValue *stack, int stack_cap,\n           vmp_bridge_fn *bridges, int bridge_count,\n           vmp_static_field_ref *static_fields, int static_field_count,\n           vmp_static_field_ref *instance_fields, int instance_field_count,\n           vmp_method_ref *method_refs, int method_ref_count,\n           const vmp_ex_entry *ex_table, int ex_table_count,\n           const char **ex_types, int ex_type_count,\n           int method_variant_id,\n           StackValue *out_ret);\n";
    }

    private static String renderCTypeHelper(String text) {
        return "static inline uint32_t " + text + "_vf_i32(jint v, uint32_t vf) {\n    uint32_t x = (uint32_t)v;\n    uint32_t z = (x == 0u) ? 1u : 0u;\n    uint32_t s = x >> 31;\n    vf ^= (x * 0x9E3779B1u) ^ ((x >> 3) | (x << 29));\n    return (vf & ~0xC0u) | (z << 6) | (s << 7);\n}\nstatic inline uint32_t " + text + "_vf_add_i32(jint a, jint b, uint32_t vf) {\n    uint32_t ua = (uint32_t)a, ub = (uint32_t)b;\n    uint32_t r = ua + ub;\n    uint32_t z = (r == 0u) ? 1u : 0u;\n    uint32_t s = r >> 31;\n    uint32_t c = (r < ua) ? 1u : 0u;\n    uint32_t o = (((ua ^ r) & (ub ^ r)) >> 31);\n    vf ^= (r * 0x45D9F3Bu) ^ ((r << 7) | (r >> 25));\n    return (vf & ~0x8C1u) | (z << 6) | (s << 7) | c | (o << 11);\n}\nstatic inline uint32_t " + text + "_vf_sub_i32(jint a, jint b, uint32_t vf) {\n    uint32_t ua = (uint32_t)a, ub = (uint32_t)b;\n    uint32_t r = ua - ub;\n    uint32_t z = (r == 0u) ? 1u : 0u;\n    uint32_t s = r >> 31;\n    uint32_t c = (ua < ub) ? 1u : 0u;\n    uint32_t o = (((ua ^ ub) & (ua ^ r)) >> 31);\n    vf ^= (r * 0x85EBCA6Bu) ^ ((r << 11) | (r >> 21));\n    return (vf & ~0x8C1u) | (z << 6) | (s << 7) | c | (o << 11);\n}\nstatic inline uint32_t " + text + "_vf_cmp_i32(jint a, jint b, uint32_t vf) {\n    return " + text + "_vf_sub_i32(a, b, vf);\n}\nstatic inline int " + text + "_vf_z(uint32_t vf) { return (int)((vf >> 6) & 1u); }\nstatic inline int " + text + "_vf_s(uint32_t vf) { return (int)((vf >> 7) & 1u); }\nstatic inline int " + text + "_vf_c(uint32_t vf) { return (int)(vf & 1u); }\nstatic inline int " + text + "_vf_o(uint32_t vf) { return (int)((vf >> 11) & 1u); }\n\n#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)\nstatic inline void " + text + "_pollute_cpu_flags(uint32_t vf, uint32_t noise) {\n    volatile uint32_t dummy = vf ^ noise;\n    __asm__ __volatile__(\"add %0, %1; xor %1, %0; test %0, %1\" : \"+r\"(dummy) : \"r\"(noise) : \"cc\");\n}\n#else\nstatic inline void " + text + "_pollute_cpu_flags(uint32_t vf, uint32_t noise) {\n    volatile uint32_t dummy = (vf + noise) ^ (vf - noise) ^ (vf & noise);\n    (void)dummy;\n}\n#endif\n\n";
    }

    private static int computeRotateByteRight(int count, int countAlt) {
        return ((count >>> countAlt) | (count << (8 - countAlt))) & 255;
    }

    private static List<String> computeGenerateDeadCodeTokens(String text, int count, long seed) {
        String[] forbidden = new String[]{
                "for(", "for (", "while(", "while (", "else", "int ", "uint", "jint ",
                "jlong ", "jclass ", "jthrowable ", "jobject ", "jstring ", "const ",
                "char ", "int16_t", "int32_t", "int64_t", "uint8_t", "uint16_t", "uint32_t"
        };
        for (String kw : forbidden) {
            if (text.contains(kw)) {
                return List.of(text);
            }
        }
        java.util.ArrayList<Integer> splits = new java.util.ArrayList<>();
        int depth = 0;
        for (int i = 0; i < text.length(); i++) {
            char ch = text.charAt(i);
            if (ch == '(' || ch == '{') {
                depth++;
            } else if (ch == ')' || ch == '}') {
                depth--;
            } else if (ch == ';' && depth == 0) {
                splits.add(i + 1);
            }
        }
        if (splits.size() < count) {
            return List.of(text);
        }
        int step = splits.size() / count;
        if (step <= 0) {
            return List.of(text);
        }
        java.util.ArrayList<String> out = new java.util.ArrayList<>(count);
        int prev = 0;
        for (int f = 0; f < count; f++) {
            int end = (f == count - 1) ? text.length() : splits.get((f + 1) * step - 1);
            String chunk = text.substring(prev, end);
            if (f < count - 1) {
                int mask = (int) finalizeSplitMixWord(seed ^ (long) f);
                chunk = chunk + String.format(" vf ^= 0x%08Xu;", mask);
            }
            out.add(chunk);
            prev = end;
        }
        return out;
    }

    private static long computeMixXorSeedWord(long value, long valueAlt) {
        return finalizeSplitMixWord(value ^ valueAlt);
    }

    private static String emitMbaAnd(int count, String text, String textAlt) {
        return "~(~" + text + " & ~" + text + ")";
    }

    private static int computeSelectBytecodeMaskOp(long[] longArray, int count, int countAlt) {
        return (int) ((longArray[(count + 5) & 7] >>> (((countAlt + count * 13) & 7) * 8)) & 7L);
    }

    private static int computeRotateByteLeft(int count, int countAlt) {
        return ((count << countAlt) | (count >>> (8 - countAlt))) & 255;
    }

    private static String renderBytecodeTable(VmDispatcherSourceEmitter.MethodDispatchMetadata methodDispatchMetadata) {
        return renderEncryptedBytecodeTable(methodDispatchMetadata, false);
    }

    private static String emitSplitMul32Variant(int count, String text, String textAlt) {
        return "((" + text + " & 0xFFFFu) * " + text + " + ((" + text + " >> 16) * " + text + " << 16))";
    }

    private static String emitMbaMulVariant(int count, String text, String textAlt) {
        switch (count & 3) {
            case 0:
                return "(" + text + " * " + textAlt + ")";
            case 1:
                return "((" + text + " & 0xFFFFFFFFull) * " + textAlt + " + ((" + text + " >> 32) * " + textAlt + " << 32))";
            case 2:
                return "(" + textAlt + " * " + text + ")";
            default:
                return "((" + text + " * (" + textAlt + " ^ 0ull)) + ((" + text + " & " + textAlt + ") & 0ull))";
        }
    }

    private static void appendEncryptedBytecodeBlocks(StringBuilder sb, VmDispatcherSourceEmitter.MethodDispatchMetadata methodDispatchMetadata, long seed, int count, long seedAlt, long seedNext) {
        int len = methodDispatchMetadata.rawBytes.length;
        int numBlocks = (len + count - 1) / count;
        long chainHash = finalizeSplitMixWord(seed ^ 0xFEEDFACECAFEBABEL);
        String fn = methodDispatchMetadata.nameOrTagTertiary;
        String text = methodDispatchMetadata.nameOrTagSecondary;
        String textAlt = methodDispatchMetadata.nameOrTag;
        sb.append("static AIDE_TLS uint8_t ").append(fn).append("_blocks[").append(len).append("];\n");
        sb.append("static AIDE_TLS uint8_t ").append(fn).append("_block_ready[").append(numBlocks).append("];\n");
        sb.append("static AIDE_TLS uint8_t ").append(fn).append("_init = 0;\n");
        sb.append("static AIDE_TLS uint64_t ").append(fn).append("_chain_hash = ")
                .append(String.format("0x%016XULL", chainHash)).append(";\n\n");
        sb.append("static int ").append(fn).append("_decrypt_block(uint32_t block_idx) {\n");
        sb.append("    if (block_idx >= ").append(numBlocks).append("u) return 1;\n");
        sb.append("    if (").append(fn).append("_block_ready[block_idx]) return 0;\n");
        sb.append("    uint32_t start = block_idx * ").append(count).append("u;\n");
        sb.append("    uint32_t end = start + ").append(count).append("u;\n");
        sb.append("    if (end > ").append(len).append("u) end = ").append(len).append("u;\n");
        sb.append("    uint8_t temp[").append(count).append("];\n");
        sb.append("    if (aide_vmp_refill(temp, ").append(text).append("_a + start, ").append(text)
                .append("_b + start, ").append(textAlt).append("_a, ").append(textAlt).append("_b, end - start, ")
                .append(String.format("0x%016XULL", seed)).append(" ^ ((uint64_t)block_idx << 32), ")
                .append(String.format("0x%016XULL", seedAlt)).append(", ")
                .append(String.format("0x%016XULL", seedNext)).append(") != 0) {\n");
        sb.append("        memset(temp, 0, sizeof(temp));\n");
        sb.append("        return 1;\n");
        sb.append("    }\n");
        sb.append("    for (uint32_t i = 0; i < (end - start); i++) {\n");
        sb.append("        ").append(fn).append("_chain_hash ^= ((uint64_t)temp[i] << ((i & 7u) * 8u));\n");
        sb.append("        ").append(fn).append("_chain_hash = (").append(fn)
                .append("_chain_hash << 13) | (").append(fn).append("_chain_hash >> 51);\n");
        sb.append("        ").append(fn).append("_blocks[start + i] = temp[i];\n");
        sb.append("    }\n");
        sb.append("    memset(temp, 0, sizeof(temp));\n");
        sb.append("    ").append(fn).append("_block_ready[block_idx] = 1;\n");
        sb.append("    return 0;\n");
        sb.append("}\n\n");
        sb.append("static int ").append(fn).append("_cached(uint8_t *out) {\n");
        sb.append("    if (!").append(fn).append("_init) {\n");
        sb.append("        memset(").append(fn).append("_block_ready, 0, sizeof(").append(fn).append("_block_ready));\n");
        sb.append("        ").append(fn).append("_init = 1;\n");
        sb.append("    }\n");
        sb.append("    for (uint32_t i = 0; i < ").append(len).append("u; i++) {\n");
        sb.append("        uint32_t block_idx = i / ").append(count).append("u;\n");
        sb.append("        if (").append(fn).append("_decrypt_block(block_idx) != 0) return 1;\n");
        sb.append("        out[i] = ").append(fn).append("_blocks[i];\n");
        sb.append("    }\n");
        sb.append("    return 0;\n");
        sb.append("}\n\n");
    }

    private static String emitMbaXorAlt(int count, String text, String textAlt) {
        return "(" + text + " + (" + text + " ^ 0ull))";
    }

    private static String emitGetFieldDispatchBody(boolean flag, String text, String textAlt) {
        return "{ uint16_t fid=" + text + "(bc,pc); pc+=2; if((int)fid>=instance_field_count) return VM_STATE_EXCEPTION; vmp_static_field_ref *_fr=&instance_fields[fid]; char _t=_fr->desc[0]; if(sp<1) return VM_STATE_EXCEPTION; jobject _o=stack[--sp].l; if(_o==NULL) { throw_npe(env, \"field null\"); " + text + " } if(sp>=stack_cap) return VM_STATE_EXCEPTION; switch(_t){case 'Z': stack[sp++].i=(*env)->GetBooleanField(env,_o,_fr->fid); break; case 'B': stack[sp++].i=(*env)->GetByteField(env,_o,_fr->fid); break; case 'C': stack[sp++].i=(*env)->GetCharField(env,_o,_fr->fid); break; case 'S': stack[sp++].i=(*env)->GetShortField(env,_o,_fr->fid); break; case 'I': stack[sp++].i=(*env)->GetIntField(env,_o,_fr->fid); break; case 'J': stack[sp++].j=(*env)->GetLongField(env,_o,_fr->fid); break; case 'F': stack[sp++].f=(*env)->GetFloatField(env,_o,_fr->fid); break; case 'D': stack[sp++].d=(*env)->GetDoubleField(env,_o,_fr->fid); break; case 'L': case '[': stack[sp++].l=(*env)->GetObjectField(env,_o,_fr->fid); break; default: return VM_STATE_EXCEPTION;} if((*env)->ExceptionCheck(env)) return VM_STATE_EXCEPTION; }";
    }

    private static int deriveBytecodeMaskKey(long seed, long[] longArray, int count, int countAlt) {
        long z = longArray[(count + 1) & 7]
                ^ ((long) countAlt * -6752110988234923001L)
                ^ ((long) (count + 5) * -3372029247567499371L)
                ^ seed;
        return (int) (finalizeSplitMixWord(z) & 255L);
    }

    public static byte[] computeEncryptMetadataBytecode(VmDispatcherSourceEmitter.MethodDispatchMetadata methodDispatchMetadata) {
        int len = methodDispatchMetadata.rawBytes.length;
        long salt;
        if (methodDispatchMetadata.flag) {
            salt = finalizeSplitMixWord(((long) methodDispatchMetadata.nameOrTagSecondary.hashCode() << 32) ^ (long) methodDispatchMetadata.nameOrTag.hashCode()
                    ^ ((long) len << 17) ^ 0x0000C11A1B1EC0DEL);
        } else {
            int kw = methodDispatchMetadata.seedWordsSecondary.length * 3;
            salt = finalizeSplitMixWord(((long) methodDispatchMetadata.nameOrTagSecondary.hashCode() << 32) ^ (long) methodDispatchMetadata.nameOrTag.hashCode()
                    ^ ((long) len << 17) ^ (long) kw);
        }
        byte[] cipherA = new byte[len];
        for (int i = 0; i < len; i++) {
            int mask = (int) (finalizeSplitMixWord(salt ^ ((long) (i + 1) * 0xA24BAED4963EE407L)) & 0xFFL);
            int v = methodDispatchMetadata.rawBytes[i] & 0xFF;
            if (methodDispatchMetadata.flag) {
                v = encodeInstructionByte(v, salt, methodDispatchMetadata.seedWords, i);
            }
            cipherA[i] = (byte) (((v ^ mask) + ((i * 17 + 31) & 0xFF)) & 0xFF);
        }
        return cipherA;
    }

    private static void emitByteArrayConstant(StringBuilder builder, String text, byte[] data) {
        builder.append("static __attribute__((used)) const uint8_t ").append(text).append("[] = {\n");
        for (int i = 0; i < data.length; i++) {
            if ((i & 15) == 0) {
                builder.append("    ");
            }
            builder.append(String.format("0x%02X", data[i] & 0xFF));
            if (i + 1 < data.length) {
                builder.append(", ");
            }
            if ((i & 15) == 15 || i + 1 == data.length) {
                builder.append('\n');
            }
        }
        builder.append("};\n");
    }

    public static String renderDispatcherBody(String text, OpcodePermutationTable opcodePermutationTable, VmDispatcherSourceEmitter.MethodDispatchMetadata methodDispatchMetadata, boolean flag) {
        return renderDispatcherBody(text, opcodePermutationTable, methodDispatchMetadata, flag, 0L, 0);
    }

    private static String formatOutputText() {
        return "\n// ==================== Aide Stack VM ====================\n#define VM_STATE_OK         0\n#define VM_STATE_EXCEPTION  1\n\n#define VM_RK_VOID    0\n#define VM_RK_INT     1\n#define VM_RK_LONG    2\n#define VM_RK_FLOAT   3\n#define VM_RK_DOUBLE  4\n#define VM_RK_OBJECT  5\n\n#define VM_OP_IFLT 0x63\n#define VM_OP_CM_REM_I32_AB 0xBF\n#define VM_OP_IASTORE 0x7B\n#define VM_OP_CM_SHR_I32_AB 0xC1\n#define VM_OP_ISHR 0x19\n#define VM_OP_CM_INC_I64_B 0xC9\n#define VM_OP_LAND 0x25\n#define VM_OP_SALOAD 0x7A\n#define VM_OP_CM_NOR_I32_AB 0xB9\n#define VM_OP_NOP 0x00\n#define VM_OP_NOP_EXT 0x0A\n#define VM_OP_CM_SHL_I64_AB 0xD3\n#define VM_OP_CM_MUL_I32_AB 0xBD\n#define VM_OP_INEG 0x1B\n#define VM_OP_IFNULL 0x6F\n#define VM_OP_I2L 0x50\n#define VM_OP_FCMPL 0x41\n#define VM_OP_I2S 0x5E\n#define VM_OP_SASTORE 0x8D\n#define VM_OP_CM_SHR_I64_AB 0xD4\n#define VM_OP_IF_ICMPGT 0x6B\n#define VM_OP_CM_MUL_I64_AB 0xD0\n#define VM_OP_DMUL 0x3A\n#define VM_OP_IFLE 0x66\n#define VM_OP_FRETURN 0x93\n#define VM_OP_IREM 0x14\n#define VM_OP_ISUB 0x11\n#define VM_OP_PUTFIELD 0x9F\n#define VM_OP_GOTO 0x60\n#define VM_OP_F2D 0x58\n#define VM_OP_I2D 0x52\n#define VM_OP_DADD 0x38\n#define VM_OP_IMUL 0x12\n#define VM_OP_DUP_X1 0x0D\n#define VM_OP_LDC_STRING 0xA4\n#define VM_OP_LUSHR 0x2A\n#define VM_OP_CM_NOT_I32_A 0xB3\n#define VM_OP_INSTANCEOF 0x9D\n#define VM_OP_SWAP 0x5F\n#define VM_OP_DUP 0x0C\n#define VM_OP_PUTSTATIC_I 0x82\n#define VM_OP_PUTSTATIC_L 0x84\n#define VM_OP_CONST_NULL 0x05\n#define VM_OP_IF_ICMPEQ 0x67\n#define VM_OP_LMUL 0x22\n#define VM_OP_DUP2_X1 0x3E\n#define VM_OP_FSUB 0x31\n#define VM_OP_INVOKEVIRTUAL 0xA0\n#define VM_OP_LASTORE 0x7C\n#define VM_OP_LREM 0x24\n#define VM_OP_IF_ICMPLE 0x6C\n#define VM_OP_DUP2 0x0F\n#define VM_OP_INVOKESTATIC 0xA2\n#define VM_OP_KEY_MIX 0x0B\n#define VM_OP_CM_USHR_I64_AB 0xD5\n#define VM_OP_CM_REM_I64_AB 0xD2\n#define VM_OP_LDC_CLASS 0xA5\n#define VM_OP_GETSTATIC_A 0x89\n#define VM_OP_IRETURN 0x91\n#define VM_OP_STORE_LOCAL 0x08\n#define VM_OP_IF_ACMPEQ 0x6D\n#define VM_OP_DREM 0x3C\n#define VM_OP_CONST_I32 0x01\n#define VM_OP_LSUB 0x21\n#define VM_OP_AASTORE 0x7F\n#define VM_OP_I2C 0x5D\n#define VM_OP_L2F 0x54\n#define VM_OP_PUTSTATIC_A 0x8A\n#define VM_OP_CM_POP_I64_B 0xC4\n#define VM_OP_GETFIELD 0x9E\n#define VM_OP_CALL_NATIVE 0x80\n#define VM_OP_GETSTATIC_I 0x81\n#define VM_OP_BALOAD 0x78\n#define VM_OP_ARETURN 0x95\n#define VM_OP_IF_ICMPLT 0x69\n#define VM_OP_F2L 0x57\n#define VM_OP_IF_ACMPNE 0x6E\n#define VM_OP_CM_NAND_I64_AB_T 0xCD\n#define VM_OP_FREM 0x34\n#define VM_OP_DUP_X2 0x0E\n#define VM_OP_ANEWARRAY 0x9B\n#define VM_OP_DASTORE 0x7E\n#define VM_OP_FADD 0x30\n#define VM_OP_CM_DIV_I32_AB 0xBE\n#define VM_OP_F2I 0x56\n#define VM_OP_INVOKEINTERFACE 0xA3\n#define VM_OP_DRETURN 0x94\n#define VM_OP_LOAD_LOCAL 0x06\n#define VM_OP_CM_POP_I32_B 0xB1\n#define VM_OP_DALOAD 0x76\n#define VM_OP_GETSTATIC_L 0x83\n#define VM_OP_FMUL 0x32\n#define VM_OP_LOR 0x26\n#define VM_OP_CM_POP_I64_A 0xC3\n#define VM_OP_CM_INC_I32_B 0xB6\n#define VM_OP_CM_NOT_I64_A 0xC6\n#define VM_OP_CASTORE 0x8C\n#define VM_OP_IADD 0x10\n#define VM_OP_LALOAD 0x74\n#define VM_OP_NEW 0x9A\n#define VM_OP_CM_NAND_I64_AB 0xCB\n#define VM_OP_I2B 0x5C\n#define VM_OP_PUTSTATIC_F 0x86\n#define VM_OP_CM_POP_I32_A 0xB0\n#define VM_OP_CM_NAND_I32_AB 0xB8\n#define VM_OP_LOOKUPSWITCH 0x72\n#define VM_OP_CM_ADD_I32_AB 0xB7\n#define VM_OP_CM_NOT_I64_B 0xC7\n#define VM_OP_IDIV 0x13\n#define VM_OP_CM_NAND_I64_AT_A 0xCE\n#define VM_OP_IF_ICMPGE 0x6A\n#define VM_OP_L2I 0x53\n#define VM_OP_LDIV 0x23\n#define VM_OP_LSHL 0x28\n#define VM_OP_CM_NOR_I64_AB 0xCC\n#define VM_OP_FNEG 0x35\n#define VM_OP_IFNE 0x62\n#define VM_OP_IALOAD 0x73\n#define VM_OP_GETSTATIC_F 0x85\n#define VM_OP_CALOAD 0x79\n#define VM_OP_MONITORENTER 0x98\n#define VM_OP_CM_NAND_I32_AT_A 0xBB\n#define VM_OP_LSHR 0x29\n#define VM_OP_DCMPL 0x43\n#define VM_OP_CONST_I64 0x02\n#define VM_OP_MULTIANEWARRAY 0xA6\n#define VM_OP_LRETURN 0x92\n#define VM_OP_LXOR 0x27\n#define VM_OP_FCMPG 0x42\n#define VM_OP_ATHROW 0x96\n#define VM_OP_IFGE 0x64\n#define VM_OP_CM_PUSH_I32_A 0xB2\n#define VM_OP_IFNONNULL 0x70\n#define VM_OP_CM_PUSH_I64_A 0xC5\n#define VM_OP_D2L 0x5A\n#define VM_OP_CM_SHL_I32_AB 0xC0\n#define VM_OP_FALOAD 0x75\n#define VM_OP_EXCEPTION_ENTER 0x97\n#define VM_OP_CM_NAND_I32_AB_T 0xBA\n#define VM_OP_IF_ICMPNE 0x68\n#define VM_OP_TABLESWITCH 0x71\n#define VM_OP_CM_DIV_I64_AB 0xD1\n#define VM_OP_FASTORE 0x7D\n#define VM_OP_LADD 0x20\n#define VM_OP_I2F 0x51\n#define VM_OP_CM_NAND_I32_BT_B 0xBC\n#define VM_OP_IAND 0x15\n#define VM_OP_CONST_F64 0x04\n#define VM_OP_CM_NAND_I64_BT_B 0xCF\n#define VM_OP_CONST_F32 0x03\n#define VM_OP_AALOAD 0x77\n#define VM_OP_POP_N 0x09\n#define VM_OP_DSUB 0x39\n#define VM_OP_MONITOREXIT 0x99\n#define VM_OP_ARRAYLENGTH 0x8E\n#define VM_OP_LNEG 0x2B\n#define VM_OP_DNEG 0x3D\n#define VM_OP_DUP2_X2 0x3F\n#define VM_OP_L2D 0x55\n#define VM_OP_IFEQ 0x61\n#define VM_OP_D2I 0x59\n#define VM_OP_NEWARRAY 0x8F\n#define VM_OP_IOR 0x16\n#define VM_OP_INVOKESPECIAL 0xA1\n#define VM_OP_GETSTATIC_D 0x87\n#define VM_OP_CHECKCAST 0x9C\n#define VM_OP_BASTORE 0x8B\n#define VM_OP_ISHL 0x18\n#define VM_OP_CM_NOT_I32_B 0xB4\n#define VM_OP_CM_INC_I64_A 0xC8\n#define VM_OP_DDIV 0x3B\n#define VM_OP_CM_USHR_I32_AB 0xC2\n#define VM_OP_IFGT 0x65\n#define VM_OP_IXOR 0x17\n#define VM_OP_D2F 0x5B\n#define VM_OP_PUTSTATIC_D 0x88\n#define VM_OP_IINC 0x07\n#define VM_OP_RETURN 0x90\n#define VM_OP_FDIV 0x33\n#define VM_OP_IUSHR 0x1A\n#define VM_OP_CM_ADD_I64_AB 0xCA\n#define VM_OP_DCMPG 0x44\n#define VM_OP_CM_INC_I32_A 0xB5\n#define VM_OP_LCMP 0x40\n\n";
    }

    private static String renderShadowSyncGuard(String text100) {
        return "{ aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int";
    }

    private static String renderEncryptedBytecodeTable(VmDispatcherSourceEmitter.MethodDispatchMetadata methodDispatchMetadata, boolean flag) {
        if (methodDispatchMetadata.flag) {
            return renderFragmentedBytecodeTable(methodDispatchMetadata);
        }
        int len = methodDispatchMetadata.rawBytes.length;
        int kw = methodDispatchMetadata.seedWordsSecondary.length * 3;
        long salt = finalizeSplitMixWord(((long) methodDispatchMetadata.nameOrTagSecondary.hashCode() << 32) ^ (long) methodDispatchMetadata.nameOrTag.hashCode()
                ^ ((long) len << 17) ^ (long) kw);
        byte[] cipherA = new byte[len];
        byte[] cipherB = new byte[len];
        for (int i = 0; i < len; i++) {
            int mask = (int) (finalizeSplitMixWord(salt ^ ((long) (i + 1) * 0xA24BAED4963EE407L)) & 0xFFL);
            int v = methodDispatchMetadata.rawBytes[i] & 0xFF;
            cipherA[i] = (byte) (((v ^ mask) + ((i * 17 + 31) & 0xFF)) & 0xFF);
            cipherB[i] = (byte) ((mask ^ ((i * 29 + 7) & 0xFF)) & 0xFF);
        }
        long[] flat = new long[kw];
        for (int r = 0; r < methodDispatchMetadata.seedWordsSecondary.length; r++) {
            flat[r * 3] = methodDispatchMetadata.seedWordsSecondary[r][0];
            flat[r * 3 + 1] = methodDispatchMetadata.seedWordsSecondary[r][1];
            flat[r * 3 + 2] = methodDispatchMetadata.seedWordsSecondary[r][2];
        }
        long[] keyA = new long[kw];
        long[] keyB = new long[kw];
        for (int idx = 0; idx < kw; idx++) {
            long rawMask = finalizeSplitMixWord(salt ^ ((long) (idx + 1) * 0xD6E8FEB86659FD93L) ^ Long.rotateLeft(flat[idx], (idx & 31) + 1));
            int rot = 7 + (int) (((long) idx * 13L + 11L) % 57L);
            long add = finalizeSplitMixWord((((long) idx << 32) ^ 0xA24BAED4963EE407L) ^ salt);
            keyA[idx] = Long.rotateLeft(flat[idx] ^ rawMask, rot) + add;
            keyB[idx] = rawMask ^ finalizeSplitMixWord(((long) idx + 0x9E3779B97F4A7C15L) ^ salt);
        }
        long expectedMask = finalizeSplitMixWord(salt ^ methodDispatchMetadata.seedValue ^ 0x6A09E667F3BCC909L);
        long hashA = Long.rotateLeft(methodDispatchMetadata.seedValue ^ expectedMask, 17) + 0xD6E8FEB86659FD93L;
        long hashB = expectedMask ^ finalizeSplitMixWord(0xBB67AE8584CAA73BL ^ salt);
        long fold = salt ^ 0xA5A5D3C19E3779B9L;
        String text = methodDispatchMetadata.nameOrTagSecondary;
        String textAlt = methodDispatchMetadata.nameOrTag;
        String fn = methodDispatchMetadata.nameOrTagTertiary;
        StringBuilder sb = new StringBuilder();
        sb.append("// Round 3: Full decryption\n");
        if ((salt & 1L) == 0L) {
            emitByteArrayConstant(sb, text + "_a", cipherA);
            emitByteArrayConstant(sb, text + "_b", cipherB);
        } else {
            emitByteArrayConstant(sb, text + "_b", cipherB);
            emitByteArrayConstant(sb, text + "_a", cipherA);
        }
        if ((salt & 2L) != 0L) {
            int mLen = Math.min(64, Math.max(8, len + 7));
            byte[] decoyM = new byte[mLen];
            for (int i = 0; i < mLen; i++) {
                decoyM[i] = (byte) (finalizeSplitMixWord((salt ^ 0xDB4F0B9175AE2165L) ^ ((long) i * 0xC2B2AE3D27D4EB4FL)) & 0xFFL);
            }
            emitByteArrayConstant(sb, text + "_m", decoyM);
        }
        if ((salt & 1L) == 0L) {
            emitMbaBitAnd(sb, textAlt + "_a", keyA);
            emitMbaBitAnd(sb, textAlt + "_b", keyB);
        } else {
            emitMbaBitAnd(sb, textAlt + "_b", keyB);
            emitMbaBitAnd(sb, textAlt + "_a", keyA);
        }
        sb.append("__attribute__((noinline)) static int ").append(fn).append("(uint8_t *out) {\n");
        sb.append("    return aide_vmp_refill(out, ").append(text).append("_a, ").append(text).append("_b, ")
                .append(textAlt).append("_a, ").append(textAlt).append("_b, ").append(len).append("u, ")
                .append(String.format("0x%016XULL, 0x%016XULL, 0x%016XULL", salt, hashA, hashB)).append(");\n");
        sb.append("}\n");
        sb.append("static AIDE_TLS uint8_t ").append(fn).append("_cache[").append(len).append("];\n");
        sb.append("static AIDE_TLS uint8_t ").append(fn).append("_scratch[").append(len).append("];\n");
        sb.append("static AIDE_TLS uint8_t ").append(fn).append("_cache_ready = 0;\n");
        sb.append("static AIDE_TLS uint32_t ").append(fn).append("_cache_epoch = 0;\n");
        sb.append("static void ").append(fn).append("_release(void) {\n");
        sb.append("    ").append(fn).append("_cache_epoch ^= 0x9E3779B9u;\n");
        sb.append("}\n");
        sb.append("static inline uint8_t ").append(fn).append("_cache_mask_next(uint64_t *s) {\n");
        sb.append("    uint64_t x = *s;\n");
        sb.append("    x ^= x << 13; x ^= x >> 7; x ^= x << 17;\n");
        sb.append("    *s = x + 0x9E3779B97F4A7C15ULL;\n");
        sb.append("    return (uint8_t)(x ^ (x >> 23) ^ (x >> 41));\n");
        sb.append("}\n");
        sb.append("static int ").append(fn).append("_cached_ptr(const uint8_t **out) {\n");
        sb.append("    if (!").append(fn).append("_cache_ready) {\n");
        sb.append("        if (").append(fn).append("(").append(fn).append("_cache) != 0) {\n");
        sb.append("            memset(").append(fn).append("_cache, 0, ").append(len).append(");\n");
        sb.append("            return 1;\n");
        sb.append("        }\n");
        sb.append("        ").append(fn).append("_cache_ready = 1;\n");
        sb.append("    }\n");
        sb.append("    ").append(fn).append("_cache_epoch++;\n");
        sb.append("    if ((").append(fn).append("_cache_epoch & 1023u) == 0u) {\n");
        sb.append("        uint64_t fold = ").append(String.format("0x%016XULL", fold))
                .append(" ^ (uint64_t)").append(fn).append("_cache_epoch;\n");
        sb.append("        for (uint32_t i = 0; i < ").append(len).append("u; i += 257u) {\n");
        sb.append("            fold ^= ((uint64_t)").append(fn).append("_cache[i] << ((i & 7u) * 8u));\n");
        sb.append("            fold = (fold << 13) | (fold >> 51);\n");
        sb.append("        }\n");
        sb.append("        if (fold == 0u) { memset(").append(fn).append("_cache, 0, ").append(len)
                .append("); ").append(fn).append("_cache_ready = 0; return 1; }\n");
        sb.append("    }\n");
        sb.append("    *out = ").append(fn).append("_cache;\n");
        sb.append("    return 0;\n");
        sb.append("}\n");
        sb.append("static int ").append(fn).append("_cached(uint8_t *out) {\n");
        sb.append("    const uint8_t *src = NULL;\n");
        sb.append("    if (").append(fn).append("_cached_ptr(&src) != 0) return 1;\n");
        sb.append("    memcpy(out, src, ").append(len).append(");\n");
        sb.append("    return 0;\n");
        sb.append("}\n\n");
        return sb.toString();
    }

    private static String renderFragmentedBytecodeTable(VmDispatcherSourceEmitter.MethodDispatchMetadata methodDispatchMetadata) {
        int len = methodDispatchMetadata.rawBytes.length;
        long[] words = methodDispatchMetadata.seedWords;
        int kw = words.length;
        long salt = finalizeSplitMixWord(((long) methodDispatchMetadata.nameOrTagSecondary.hashCode() << 32) ^ (long) methodDispatchMetadata.nameOrTag.hashCode()
                ^ ((long) len << 17) ^ 0x0000C11A1B1EC0DEL);
        byte[] cipherA = new byte[len];
        byte[] cipherB = new byte[len];
        for (int i = 0; i < len; i++) {
            int mask = (int) (finalizeSplitMixWord(salt ^ ((long) (i + 1) * 0xA24BAED4963EE407L)) & 0xFFL);
            int v = encodeInstructionByte(methodDispatchMetadata.rawBytes[i] & 0xFF, salt, words, i);
            cipherA[i] = (byte) (((v ^ mask) + ((i * 17 + 31) & 0xFF)) & 0xFF);
            cipherB[i] = (byte) ((mask ^ ((i * 29 + 7) & 0xFF)) & 0xFF);
        }
        long[] keyA = new long[kw];
        long[] keyB = new long[kw];
        for (int idx = 0; idx < kw; idx++) {
            long rawMask = finalizeSplitMixWord(salt ^ ((long) (idx + 1) * 0xD6E8FEB86659FD93L) ^ Long.rotateLeft(words[idx], (idx & 31) + 1));
            int rot = 7 + (int) (((long) idx * 13L + 11L) % 57L);
            long add = finalizeSplitMixWord((((long) idx << 32) ^ 0xA24BAED4963EE407L) ^ salt);
            keyA[idx] = Long.rotateLeft(words[idx] ^ rawMask, rot) + add;
            keyB[idx] = rawMask ^ finalizeSplitMixWord(((long) idx + 0x9E3779B97F4A7C15L) ^ salt);
        }
        long expectedMask = finalizeSplitMixWord(salt ^ methodDispatchMetadata.seedValue ^ 0x6A09E667F3BCC909L);
        long hashA = Long.rotateLeft(methodDispatchMetadata.seedValue ^ expectedMask, 17) + 0xD6E8FEB86659FD93L;
        long hashB = expectedMask ^ finalizeSplitMixWord(0xBB67AE8584CAA73BL ^ salt);
        long fold = salt ^ 0xA5A5D3C19E3779B9L;
        String text = methodDispatchMetadata.nameOrTagSecondary;
        String textAlt = methodDispatchMetadata.nameOrTag;
        String fn = methodDispatchMetadata.nameOrTagTertiary;
        String saltHex = String.format("0x%016XULL", salt);
        String hashAHex = String.format("0x%016XULL", hashA);
        String hashBHex = String.format("0x%016XULL", hashB);
        String foldHex = String.format("0x%016XULL", fold);
        StringBuilder sb = new StringBuilder();
        emitByteArrayConstant(sb, text + "_a", cipherA);
        emitByteArrayConstant(sb, text + "_b", cipherB);
        emitMbaBitAnd(sb, textAlt + "_a", keyA);
        emitMbaBitAnd(sb, textAlt + "_b", keyB);
        sb.append("static inline uint64_t ").append(fn).append("_rotl64(uint64_t v, uint32_t r) { return (v << r) | (v >> (64u - r)); }\n");
        sb.append("static inline uint64_t ").append(fn).append("_rotr64(uint64_t v, uint32_t r) { return (v >> r) | (v << (64u - r)); }\n");
        sb.append("static inline uint8_t ").append(fn).append("_rotl8(uint8_t v, uint8_t r) { return (uint8_t)(((uint32_t)v << r) | ((uint32_t)v >> (8u - r))); }\n");
        sb.append("static inline uint8_t ").append(fn).append("_rotr8(uint8_t v, uint8_t r) { return (uint8_t)(((uint32_t)v >> r) | ((uint32_t)v << (8u - r))); }\n");
        sb.append("static inline uint64_t ").append(fn).append("_mix64(uint64_t x) {\n");
        sb.append("    x ^= x >> 30; x *= 0xBF58476D1CE4E5B9ULL; x ^= x >> 27; x *= 0x94D049BB133111EBULL; return x ^ (x >> 31);\n");
        sb.append("}\n");
        sb.append("static inline uint32_t ").append(fn).append("_key_rot(uint32_t idx) { return 7u + (uint32_t)((((uint64_t)idx * 13ULL) + 11ULL) % 57ULL); }\n");
        sb.append("static inline uint64_t ").append(fn).append("_key_word(uint32_t idx) {\n");
        sb.append("    uint64_t salt = ").append(saltHex).append(";\n");
        sb.append("    uint64_t mask = ").append(fn).append("_mix64(((uint64_t)idx + 0x9E3779B97F4A7C15ULL) ^ salt) ^ ").append(textAlt).append("_b[idx];\n");
        sb.append("    uint64_t add = ").append(fn).append("_mix64((((uint64_t)idx << 32) ^ 0xA24BAED4963EE407ULL) ^ salt);\n");
        sb.append("    uint64_t v = ").append(textAlt).append("_a[idx] - add;\n");
        sb.append("    return ").append(fn).append("_rotr64(v, ").append(fn).append("_key_rot(idx)) ^ mask;\n");
        sb.append("}\n");
        sb.append("static inline uint8_t ").append(fn).append("_cmd(const uint64_t *w, uint32_t round, uint32_t pos) {\n");
        sb.append("    uint64_t z = w[4u + (round & 3u)] ^ ((uint64_t)pos * 0xD1342543DE82EF95ULL) ^ ((uint64_t)round * 0x9E3779B97F4A7C15ULL);\n");
        sb.append("    return (uint8_t)").append(fn).append("_mix64(z);\n");
        sb.append("}\n");
        sb.append("static inline uint8_t ").append(fn).append("_op(const uint64_t *w, uint32_t round) {\n");
        sb.append("    return (uint8_t)((w[4u + (round & 3u)] >> ((round * 11u) & 63u)) & 7u);\n");
        sb.append("}\n");
        sb.append("static inline uint8_t ").append(fn).append("_bitrev8(uint8_t v) {\n");
        sb.append("    v = (uint8_t)(((v & 0xF0u) >> 4) | ((v & 0x0Fu) << 4));\n");
        sb.append("    v = (uint8_t)(((v & 0xCCu) >> 2) | ((v & 0x33u) << 2));\n");
        sb.append("    return (uint8_t)(((v & 0xAAu) >> 1) | ((v & 0x55u) << 1));\n");
        sb.append("}\n");
        sb.append("static inline uint8_t ").append(fn).append("_mba_add8(uint8_t a, uint8_t b) { return (uint8_t)((a ^ b) + ((a & b) << 1)); }\n");
        sb.append("static inline uint8_t ").append(fn).append("_mba_sub8(uint8_t a, uint8_t b) { return (uint8_t)(").append(fn).append("_mba_add8(a, (uint8_t)~b) + 1u); }\n");
        sb.append("static inline uint8_t ").append(fn).append("_mba_xor8(uint8_t a, uint8_t b) { return (uint8_t)((a | b) & (uint8_t)~(a & b)); }\n");
        sb.append("static inline uint8_t ").append(fn).append("_inv(uint8_t v, uint8_t op, uint8_t c) {\n");
        sb.append("    uint8_t r = (uint8_t)((c & 7u) + 1u);\n");
        sb.append("    switch (op & 7u) { case 0: return ").append(fn).append("_mba_xor8(v, c); case 1: return ").append(fn)
                .append("_mba_sub8(v, c); case 2: return ").append(fn).append("_mba_add8(v, c); case 3: return ").append(fn)
                .append("_rotr8(v, r); case 4: return ").append(fn).append("_rotl8(v, r); case 5: return ").append(fn)
                .append("_mba_xor8(v, 0xFFu); case 6: return ").append(fn).append("_mba_sub8(c, v); default: return ").append(fn).append("_bitrev8(v); }\n");
        sb.append("}\n");
        sb.append("static inline uint8_t ").append(fn).append("_outer_cmd(const uint64_t *w, uint32_t round, uint32_t pos) {\n");
        sb.append("    uint64_t z = w[(round + 1u) & 7u] ^ ((uint64_t)pos * 0xA24BAED4963EE407ULL) ^ ((uint64_t)(round + 5u) * 0xD1342543DE82EF95ULL) ^ ").append(saltHex).append(";\n");
        sb.append("    return (uint8_t)").append(fn).append("_mix64(z);\n");
        sb.append("}\n");
        sb.append("static inline uint8_t ").append(fn).append("_outer_op(const uint64_t *w, uint32_t round, uint32_t pos) {\n");
        sb.append("    return (uint8_t)((w[(round + 5u) & 7u] >> (((pos + round * 13u) & 7u) * 8u)) & 7u);\n");
        sb.append("}\n");
        sb.append("static inline uint8_t ").append(fn).append("_outer_inv_round(uint8_t v, uint8_t op, uint8_t c) {\n");
        sb.append("    uint8_t r = (uint8_t)((c & 7u) + 1u);\n");
        sb.append("    switch (op & 7u) { case 0: return ").append(fn).append("_mba_xor8(v, c); case 1: return ").append(fn)
                .append("_mba_sub8(v, c); case 2: return ").append(fn).append("_mba_add8(v, c); case 3: return ").append(fn)
                .append("_rotr8(v, r); case 4: return ").append(fn).append("_rotl8(v, r); case 5: return ").append(fn)
                .append("_mba_xor8(v, 0xFFu); case 6: return ").append(fn).append("_mba_sub8(c, v); default: return ").append(fn).append("_bitrev8(v); }\n");
        sb.append("}\n");
        sb.append("static inline uint8_t ").append(fn).append("_outer_inv(uint8_t v, const uint64_t *w, uint32_t pos) {\n");
        sb.append("    for (int round = 2; round >= 0; round--) v = ").append(fn).append("_outer_inv_round(v, ")
                .append(fn).append("_outer_op(w, (uint32_t)round, pos), ").append(fn).append("_outer_cmd(w, (uint32_t)round, pos));\n");
        sb.append("    return v;\n");
        sb.append("}\n");
        sb.append("__attribute__((noinline)) static int ").append(fn).append("(uint8_t *out) {\n");
        sb.append("    uint64_t w[8];\n");
        sb.append("    for (uint32_t i = 0; i < 8u; i++) w[i] = ").append(fn).append("_key_word(i);\n");
        sb.append("    uint64_t key = w[0] ^ ((uint64_t)").append(len).append("u * 0x9E3779B97F4A7C15ULL);\n");
        sb.append("    uint64_t pc_crc = w[1] ^ ((uint64_t)").append(len).append("u * 0xD6E8FEB86659FD93ULL);\n");
        sb.append("    for (uint32_t i = 0; i < ").append(len).append("u; i++) {\n");
        sb.append("        uint8_t mask = (uint8_t)(").append(text).append("_b[i] ^ ((i * 29u + 7u) & 0xFFu));\n");
        sb.append("        uint8_t enc = ").append(fn).append("_outer_inv((uint8_t)((").append(text).append("_a[i] - ((i * 17u + 31u) & 0xFFu)) ^ mask), w, i);\n");
        sb.append("        uint8_t value = (uint8_t)(enc ^ (uint8_t)").append(fn).append("_mix64(key ^ pc_crc ^ ((uint64_t)i * 0xA24BAED4963EE407ULL)));\n");
        sb.append("        for (int round = 3; round >= 0; round--) value = ").append(fn).append("_inv(value, ")
                .append(fn).append("_op(w, (uint32_t)round), ").append(fn).append("_cmd(w, (uint32_t)round, i));\n");
        sb.append("        out[i] = value;\n");
        sb.append("        uint64_t rs = w[(i >> 1u) & 7u] ^ ((uint64_t)i * 0xC2B2AE3D27D4EB4FULL);\n");
        sb.append("        key = ").append(fn).append("_rotl64(key ^ (uint64_t)value ^ ((uint64_t)enc << 8) ^ ").append(fn).append("_mix64(w[3] ^ rs), 7u + (i & 15u));\n");
        sb.append("        pc_crc = ").append(fn).append("_mix64(pc_crc + ((uint64_t)value << ((i & 7u) * 8u)) + ((uint64_t)(i + 1u) * 0x9E3779B185EBCA87ULL));\n");
        sb.append("    }\n");
        sb.append("    uint64_t h = 0xCBF29CE484222325ULL;\n");
        sb.append("    for (uint32_t i = 0; i < ").append(len).append("u; i++) { h ^= (uint64_t)(out[i] + (i & 0xFFu)); h *= 0x100000001B3ULL; h ^= h >> 29; }\n");
        sb.append("    uint64_t expected = (").append(fn).append("_rotr64(").append(hashAHex)
                .append(" - 0xD6E8FEB86659FD93ULL, 17u) ^ (").append(hashBHex).append(" ^ ")
                .append(fn).append("_mix64(0xBB67AE8584CAA73BULL ^ ").append(saltHex).append(")));\n");
        sb.append("    if (h != expected) { for (uint32_t i = 0; i < ").append(len).append("u; i++) out[i] ^= (uint8_t)((h >> ((i & 7u) * 8u)) + i * 31u); }\n");
        sb.append("    memset(w, 0, sizeof(w));\n");
        sb.append("    return 0;\n");
        sb.append("}\n");
        sb.append("static AIDE_TLS uint8_t ").append(fn).append("_cache[").append(len).append("];\n");
        sb.append("static AIDE_TLS uint8_t ").append(fn).append("_scratch[").append(len).append("];\n");
        sb.append("static AIDE_TLS uint8_t ").append(fn).append("_cache_ready = 0;\n");
        sb.append("static AIDE_TLS uint32_t ").append(fn).append("_cache_epoch = 0;\n");
        sb.append("static void ").append(fn).append("_release(void) {\n");
        sb.append("    ").append(fn).append("_cache_epoch ^= 0x9E3779B9u;\n");
        sb.append("}\n");
        sb.append("static int ").append(fn).append("_cached_ptr(const uint8_t **out) {\n");
        sb.append("    if (!").append(fn).append("_cache_ready) { if (").append(fn).append("(").append(fn)
                .append("_cache) != 0) { ").append(fn).append("_release(); return 1; } ").append(fn).append("_cache_ready = 1; }\n");
        sb.append("    ").append(fn).append("_cache_epoch++;\n");
        sb.append("    if ((").append(fn).append("_cache_epoch & 1023u) == 0u) {\n");
        sb.append("        uint64_t fold = ").append(foldHex).append(" ^ (uint64_t)").append(fn).append("_cache_epoch;\n");
        sb.append("        for (uint32_t i = 0; i < ").append(len).append("u; i += 257u) { fold ^= ((uint64_t)")
                .append(fn).append("_cache[i] << ((i & 7u) * 8u)); fold = (fold << 13) | (fold >> 51); }\n");
        sb.append("        if (fold == 0u) { ").append(fn).append("_release(); return 1; }\n");
        sb.append("    }\n");
        sb.append("    *out = ").append(fn).append("_cache;\n");
        sb.append("    return 0;\n");
        sb.append("}\n");
        sb.append("static int ").append(fn).append("_cached(uint8_t *out) {\n");
        sb.append("    const uint8_t *src = NULL;\n");
        sb.append("    if (").append(fn).append("_cached_ptr(&src) != 0) return 1;\n");
        sb.append("    memcpy(out, src, ").append(len).append(");\n");
        sb.append("    return 0;\n");
        sb.append("}\n\n");
        return sb.toString();
    }

    private static void emitMbaBitAnd(StringBuilder builder, String text, long[] numbers) {
        builder.append("static __attribute__((used)) const uint64_t ").append(text).append("[] = {\n");
        for (int i = 0; i < numbers.length; i++) {
            if ((i & 1) == 0) {
                builder.append("    ");
            }
            builder.append(String.format("0x%016XULL", numbers[i]));
            if (i + 1 < numbers.length) {
                builder.append(", ");
            }
            if ((i & 1) == 1 || i + 1 == numbers.length) {
                builder.append('\n');
            }
        }
        builder.append("};\n");
    }

    private static String readVmBodySource() {
        return vmBody("i0oLO");
    }

    public static String readCompactVmRuntimeCSource() {
        return vmBody("oI0i");
    }

    private static String renderStackOpHandler(int text100, String text) {
        switch (text100) {
            case 14:
                return "{ uint8_t _f=" + text + "(bc,pc,0u,1u); pc++; if(_f==0){if(sp<3||sp>=stack_cap)return VM_STATE_EXCEPTION;StackValue v1=stack[sp-1],v2=stack[sp-2],v3=stack[sp-3];stack[sp-3]=v1;stack[sp-2]=v3;stack[sp-1]=v2;stack[sp++]=v1;}else if(_f==1){if(sp<2||sp>=stack_cap)return VM_STATE_EXCEPTION;StackValue v1=stack[sp-1],v2=stack[sp-2];stack[sp-2]=v1;stack[sp-1]=v2;stack[sp++]=v1;}else return VM_STATE_EXCEPTION; }";
            case 15:
                return "{ uint8_t _f=" + text + "(bc,pc,0u,1u); pc++; if(_f==0){if(sp<2||sp+2>stack_cap)return VM_STATE_EXCEPTION;StackValue v1=stack[sp-1],v2=stack[sp-2];stack[sp++]=v2;stack[sp++]=v1;}else if(_f==1){if(sp<1||sp>=stack_cap)return VM_STATE_EXCEPTION;stack[sp]=stack[sp-1];sp++;}else return VM_STATE_EXCEPTION; }";
            case 62:
                return "{ uint8_t _f=" + text + "(bc,pc,0u,1u); pc++; if(_f==0){if(sp<3||sp+2>stack_cap)return VM_STATE_EXCEPTION;StackValue v1=stack[sp-1],v2=stack[sp-2],v3=stack[sp-3];stack[sp-3]=v2;stack[sp-2]=v1;stack[sp-1]=v3;stack[sp++]=v2;stack[sp++]=v1;}else if(_f==1){if(sp<2||sp>=stack_cap)return VM_STATE_EXCEPTION;StackValue v1=stack[sp-1],v2=stack[sp-2];stack[sp-2]=v1;stack[sp-1]=v2;stack[sp++]=v1;}else return VM_STATE_EXCEPTION; }";
            case 63:
                return "{ uint8_t _f=" + text + "(bc,pc,0u,1u); pc++; if(_f==0){if(sp<4||sp+2>stack_cap)return VM_STATE_EXCEPTION;StackValue v1=stack[sp-1],v2=stack[sp-2],v3=stack[sp-3],v4=stack[sp-4];stack[sp-4]=v2;stack[sp-3]=v1;stack[sp-2]=v4;stack[sp-1]=v3;stack[sp++]=v2;stack[sp++]=v1;}else if(_f==1){if(sp<3||sp+2>stack_cap)return VM_STATE_EXCEPTION;StackValue v1=stack[sp-1],v2=stack[sp-2],v3=stack[sp-3];stack[sp-3]=v2;stack[sp-2]=v1;stack[sp-1]=v3;stack[sp++]=v2;stack[sp++]=v1;}else if(_f==2){if(sp<3||sp>=stack_cap)return VM_STATE_EXCEPTION;StackValue v1=stack[sp-1],v2=stack[sp-2],v3=stack[sp-3];stack[sp-3]=v1;stack[sp-2]=v3;stack[sp-1]=v2;stack[sp++]=v1;}else if(_f==3){if(sp<2||sp>=stack_cap)return VM_STATE_EXCEPTION;StackValue v1=stack[sp-1],v2=stack[sp-2];stack[sp-2]=v1;stack[sp-1]=v2;stack[sp++]=v1;}else return VM_STATE_EXCEPTION; }";
            default:
                throw new IllegalArgumentException("unsupported dup opcode " + text100);
        }
    }

    private static String emitOpcodeMaskFunction(String text, long value, int count) {
        return "static inline uint8_t " + text + "_op_mask(uint64_t seed, uint32_t off, uint32_t index, uint32_t width) {\n    uint64_t z = seed ^ ((uint64_t)off * 0x9E3779B185EBCA87ULL) ^ ((uint64_t)index * 0xC2B2AE3D27D4EB4FULL) ^ ((uint64_t)width * 0x165667B19E3779F9ULL);\n    z ^= z >> 33; z *= 0xFF51AFD7ED558CCDULL; z ^= z >> 29;\n    return (uint8_t)z;\n}\nstatic inline uint8_t " + text + "_op_add(uint64_t seed, uint32_t off, uint32_t index, uint32_t width) {\n    uint64_t z = seed + ((uint64_t)off * 0xD6E8FEB86659FD93ULL) + ((uint64_t)(index + 1u) * 0xA5A5A5A5A5A5A5A5ULL) + width;\n    z ^= z >> 32; z *= 0x94D049BB133111EBULL; z ^= z >> 31;\n    return (uint8_t)z;\n}\nstatic inline uint8_t " + text + "_op_salt(uint64_t seed, uint32_t off, uint32_t index, uint32_t width) {\n    uint64_t z = (seed << 7) ^ (seed >> 11) ^ ((uint64_t)off * 0xBF58476D1CE4E5B9ULL) ^ ((uint64_t)(index + width) * 0xD1342543DE82EF95ULL);\n    z ^= z >> 30; z *= 0xBF58476D1CE4E5B9ULL; z ^= z >> 27;\n    return (uint8_t)z;\n}\nstatic inline uint8_t " + text + "_opcode_mask(uint64_t seed, uint32_t off) {\n    uint32_t r = off & 63u;\n    uint64_t rot = r == 0u ? seed : ((seed << r) | (seed >> (64u - r)));\n    uint64_t z = seed ^ ((uint64_t)off * 0xA24BAED4963EE407ULL) ^ rot;\n    z ^= z >> 30; z *= 0xBF58476D1CE4E5B9ULL; z ^= z >> 27;\n    return (uint8_t)z;\n}\nstatic inline uint8_t " + text + "_op_opcode(const uint8_t *bc, const uint8_t *p) {\n    uint32_t off = (uint32_t)(p - bc);\n    uint64_t seed = 0x0000000000000000ULL;\n    return (uint8_t)(*p ^ " + text + "_opcode_mask(seed, off));\n}\nstatic inline uint8_t " + text + "_op_opcode_vf(const uint8_t *bc, const uint8_t *p, uint32_t vf, uint32_t tick) {\n    (void)vf; (void)tick;\n    return " + text + "_op_opcode(bc, p);\n}\nstatic inline uint8_t " + text + "_op_u8(const uint8_t *bc, const uint8_t *p, uint32_t index, uint32_t width) {\n    uint32_t off = (uint32_t)(p - bc);\n    uint32_t rot = ((off + index * 3u + width * 5u) & 7u) + 1u;\n    uint8_t mask = " + text + "_op_mask(0x0000000000000000ULL, off, index, width);\n    uint8_t add = " + text + "_op_add(0x0000000000000000ULL, off, index, width);\n    uint8_t salt = " + text + "_op_salt(0x0000000000000000ULL, off, index, width);\n    uint8_t x = (uint8_t)((*p - add) ^ mask);\n    return (uint8_t)(x - salt);\n}\nstatic inline uint16_t " + text + "_op_u16(const uint8_t *bc, const uint8_t *p) {\n    return ((uint16_t)" + text + "_op_u8(bc, p, 0u, 2u) << 8) | (uint16_t)" + text + "_op_u8(bc, p + 1, 1u, 2u);\n}\nstatic inline int16_t " + text + "_op_i16(const uint8_t *bc, const uint8_t *p) { return (int16_t)" + text + "_op_u16(bc, p); }\nstatic inline int32_t " + text + "_op_i32(const uint8_t *bc, const uint8_t *p) {\n    return (int32_t)(((uint32_t)" + text + "_op_u8(bc, p, 0u, 4u) << 24) | ((uint32_t)" + text + "_op_u8(bc, p + 1, 1u, 4u) << 16) | ((uint32_t)" + text + "_op_u8(bc, p + 2, 2u, 4u) << 8) | (uint32_t)" + text + "_op_u8(bc, p + 3, 3u, 4u));\n}\nstatic inline int64_t " + text + "_op_i64(const uint8_t *bc, const uint8_t *p) {\n    return (int64_t)(((uint64_t)" + text + "_op_u8(bc, p, 0u, 8u) << 56) | ((uint64_t)" + text + "_op_u8(bc, p + 1, 1u, 8u) << 48) | ((uint64_t)" + text + "_op_u8(bc, p + 2, 2u, 8u) << 40) | ((uint64_t)" + text + "_op_u8(bc, p + 3, 3u, 8u) << 32) | ((uint64_t)" + text + "_op_u8(bc, p + 4, 4u, 8u) << 24) | ((uint64_t)" + text + "_op_u8(bc, p + 5, 5u, 8u) << 16) | ((uint64_t)" + text + "_op_u8(bc, p + 6, 6u, 8u) << 8) | (uint64_t)" + text + "_op_u8(bc, p + 7, 7u, 8u));\n}\nstatic inline float " + text + "_op_f32(const uint8_t *bc, const uint8_t *p) { uint32_t u = (uint32_t)" + text + "_op_i32(bc, p); float f; memcpy(&f, &u, 4); return f; }\nstatic inline double " + text + "_op_f64(const uint8_t *bc, const uint8_t *p) { uint64_t u = (uint64_t)" + text + "_op_i64(bc, p); double d; memcpy(&d, &u, 8); return d; }\n\n";
    }

    /**
     * 64-bit hash of a byte array: FNV-1a style with a per-byte xor-shift.
     *
     * <pre>
     *   h = 0xcbf29ce484222325            // FNV-1a 64 offset basis, no finalizer
     *   for (i = 0; i &lt; n; i++) {
     *       t = (h ^ ((i &amp; 0xff) + (data[i] &amp; 0xff))) * 0x100000001b3;
     *       h = t ^ (t &gt;&gt;&gt; 29);          // truncated to 64 bits at every step
     *   }
     * </pre>
     *
     * <p>Recovered from the native body at RVA 0x6720f90 (the binding-table entry 0x6721890 is an anti-tamper
     * trampoline). The mixing is an inlined block at 0x67217ae-0x6721800 with the running state in [rbp+0x7c8]; the
     * two loops that looked like candidates (0x6721110, 0x6721480) belong to the {@code array == null} error path
     * ({@code test rsi,rsi; jne} skips them for a non-null array), and none of the 13 call targets in the body is
     * invoked per byte (counted by patching each call site with a counter trampoline in the loaded module).
     *
     * <p>Verified against the native on 4,548 inputs (the 2,048-entry golden table plus 2,500 fresh random arrays,
     * lengths 0-1,024 including the 255/256/257/511/512/513 boundaries): 0 mismatches. The index only uses its low
     * eight bits, so inputs longer than 256 bytes wrap the index, matching the native. See
     * work/reports/liiol-model.md and work/behaviour/LiiolModelProbe.java.
     */
    static long computeHashBytecodePayload(byte[] text100) {
        long h = 0xcbf29ce484222325L;
        for (int i = 0; i < text100.length; i++) {
            long t = (h ^ (long) ((i & 0xff) + (text100[i] & 0xff))) * 0x100000001b3L;
            h = t ^ (t >>> 29);
        }
        return h;
    }

    private static String emitMbaBitAnd(int count, String text, String textAlt) {
        return "((" + text + " | " + text + ") & ~(" + text + " & " + text + "))";
    }

    private static String emitMultiANewArrayDispatchBody(String text, String textAlt) {
        return "{ uint32_t _site=(uint32_t)(op_pc-bc); uint8_t _tl=" + text + "(bc,pc,0u,1u); pc++; uint8_t _tk=" + text + "(bc,pc,0u,1u); pc++; if(_tl==0||_tl>240) return VM_STATE_EXCEPTION; char _tn[256]; for(uint8_t _ti=0;_ti<_tl;_ti++){uint8_t _eb=" + text + "(bc,pc,0u,1u); pc++; uint8_t _mk=aide_vm_lit_mask(_tk,(uint32_t)_ti,(uint32_t)method_variant_id,_site,(uint32_t)_tl,VM_OP_MULTIANEWARRAY); _tn[_ti]=(char)aide_vm_lit_xor8(_eb,_mk,_site^((uint32_t)_tl<<8)^(uint32_t)_ti);} _tn[_tl]=0; uint8_t _dims=" + text + "(bc,pc,0u,1u); pc++; if(_dims==0||_dims>16||sp<(int)_dims||sp>=stack_cap) return VM_STATE_EXCEPTION; jint _ds[16]; for(int _di=(int)_dims-1;_di>=0;_di--){_ds[_di]=stack[--sp].i;} jobject _arr=vm_new_multi_array(env,_tn,_ds,0,(int)_dims); if(_arr==NULL||(*env)->ExceptionCheck(env)) { memset(_ds,0,sizeof(_ds)); " + text + " } stack[sp++].l=_arr; memset(_ds,0,sizeof(_ds)); }";
    }

    private static String emitMbaAddSecondary(String text) {
        return "{ uint32_t _site=(uint32_t)(op_pc-bc); uint8_t _sl=" + text + "(bc,pc,0u,1u); pc++; uint8_t _sk=" + text + "(bc,pc,0u,1u); pc++; if(_sl>240||sp>=stack_cap) return VM_STATE_EXCEPTION; char _sv[241]; for(uint8_t _si=0;_si<_sl;_si++){uint8_t _eb=" + text + "(bc,pc,0u,1u); pc++; uint8_t _mk=aide_vm_lit_mask(_sk,(uint32_t)_si,(uint32_t)method_variant_id,_site,(uint32_t)_sl,VM_OP_LDC_STRING); _sv[_si]=(char)aide_vm_lit_xor8(_eb,_mk,_site^((uint32_t)_sl<<8)^(uint32_t)_si);} _sv[_sl]=0; jstring _js=(*env)->NewStringUTF(env,_sv); memset(_sv,0,sizeof(_sv)); if(_js==NULL||(*env)->ExceptionCheck(env)) return VM_STATE_EXCEPTION; stack[sp++].l=(jobject)_js; }";
    }

    private static String renderEXCEPTIONStack(int count, long value, String text) {
        return "if (sp >= stack_cap) return VM_STATE_EXCEPTION; stack[sp++].i = " + text + "_i32(bc, pc); pc += 4;";
    }

    private static int encodeInstructionByte(int text100, long seed, long[] longArray, int opcode) {
        int v = text100 & 255;
        for (int r = 0; r < 3; r++) {
            int op = computeSelectBytecodeMaskOp(longArray, r, opcode);
            int c = deriveBytecodeMaskKey(seed, longArray, r, opcode);
            int rot = (c & 7) + 1;
            switch (op & 7) {
                case 0:
                    v = (v ^ c) & 255;
                    break;
                case 1:
                    v = emitMbaBitAnd(v, c);
                    break;
                case 2:
                    v = (v - c) & 255;
                    break;
                case 3:
                    v = computeRotateByteLeft(v, rot);
                    break;
                case 4:
                    v = computeRotateByteRight(v, rot);
                    break;
                case 5:
                    v = (v ^ 255) & 255;
                    break;
                case 6:
                    v = (c - v) & 255;
                    break;
                default:
                    v = ((v & 240) >>> 4) | ((v & 15) << 4);
                    v = ((v & 204) >>> 2) | ((v & 51) << 2);
                    v = (((v & 170) >>> 1) | ((v & 85) << 1)) & 255;
                    break;
            }
        }
        return v;
    }

    public static String renderDispatcherBody(String text100, OpcodePermutationTable opcodePermutationTable) {
        return renderDispatcherBody(text100, opcodePermutationTable, null, false);
    }

    private static String emitMbaSubZeroAlt(int count, String text) {
        return "(0ull - " + text + ")";
    }

    private static String emitMbaXor(String text100, OpcodePermutationTable opcodePermutationTable, VmDispatcherSourceEmitter.MethodDispatchMetadata methodDispatchMetadata, boolean flag, long seed, int count, boolean[] flags) {
        long seedAlt = opcodePermutationTable.getPrimarySeed();
        long seedNext = opcodePermutationTable.getSecondarySeed();
        long s = seedAlt ^ seedNext;
        boolean hasBlob = (methodDispatchMetadata != null);
        StringBuilder sb = new StringBuilder(32768);
        sb.append("\n// ===== cryptographic VM dispatcher : ").append(text100).append(" =====\n");
        if (hasBlob) {
            sb.append(renderEncryptedBytecodeTable(methodDispatchMetadata, false));
        }
        sb.append(renderVmOperandDecoder(text100, seed, count));
        sb.append(renderCTypeHelper(text100 + "_op"));
        long base = finalizeSplitMixWord(s ^ -4132994306676758123L);
        long deriveXor = finalizeSplitMixWord(base ^ 5871781006564002453L);
        long deriveMul = finalizeSplitMixWord(base ^ 7809847782465536322L) | 1L;
        sb.append("static inline uint64_t ").append(text100).append("_derive(uint8_t op, uint32_t vf, uint32_t tick) {\n")
                .append("    uint64_t h = (uint64_t)op ^ ").append(String.format("0x%016XULL", deriveXor)).append(";\n")
                .append("    (void)vf; (void)tick;\n")
                .append("    h *= ").append(String.format("0x%016XULL", deriveMul)).append(";\n")
                .append("    h ^= h >> 33;\n")
                .append("    h += 0x9E3779B97F4A7C15ULL;\n")
                .append("    h ^= h >> 29;\n")
                .append("    h *= 0xBF58476D1CE4E5B9ULL;\n")
                .append("    h ^= h >> 31;\n")
                .append("    return h;\n")
                .append("}\n\n");
        sb.append("__attribute__((noinline, hot)) static int ").append(text100).append("(JNIEnv *env, jobject thiz,\n")
                .append("           const uint8_t *bc, uint32_t bc_len,\n")
                .append("           StackValue *locals, int local_count,\n")
                .append("           StackValue *stack, int stack_cap,\n")
                .append("           vmp_bridge_fn *bridges, int bridge_count,\n")
                .append("           vmp_static_field_ref *static_fields, int static_field_count,\n")
                .append("           vmp_static_field_ref *instance_fields, int instance_field_count,\n")
                .append("           vmp_method_ref *method_refs, int method_ref_count,\n")
                .append("           const vmp_ex_entry *ex_table, int ex_table_count,\n")
                .append("           const char **ex_types, int ex_type_count,\n")
                .append("           int method_variant_id,\n")
                .append("           StackValue *out_ret) {\n")
                .append("    void (*aide_vmp_bc_release)(void) = NULL;\n");
        if (hasBlob) {
            int blen = methodDispatchMetadata.rawBytes.length;
            sb.append("    (void)bc;\n")
                    .append("    aide_vmp_bc_release = ").append(methodDispatchMetadata.nameOrTagTertiary).append("_release;\n")
                    .append("    const uint8_t *aide_vmp_cached_bc = NULL;\n")
                    .append("    if (").append(methodDispatchMetadata.nameOrTagTertiary).append("_cached_ptr(&aide_vmp_cached_bc) != 0) {\n")
                    .append("        aide_vm_last_reason = 43u; aide_vm_last_mid = bc_len; aide_vm_last_argc = ").append(blen).append("u;\n")
                    .append("        aide_vmp_bc_release();\n")
                    .append("        return VM_STATE_EXCEPTION;\n")
                    .append("    }\n")
                    .append("    bc = aide_vmp_cached_bc;\n")
                    .append("    bc_len = ").append(blen).append(";\n");
        }
        sb.append(renderCtxLayout(text100, seedAlt, seedNext));
        long initNoise = finalizeSplitMixWord(s ^ 8796040305761435870L);
        long initKeyChain = finalizeSplitMixWord(s ^ -6245369744601490593L);
        sb.append("    pc = bc;\n")
                .append("    sp = 0;\n")
                .append("    vm_state = VM_STATE_OK;\n")
                .append("    aide_vm_shadow_array shadow_arrays[16];\n")
                .append("    for (int _sai = 0; _sai < 16; _sai++) aide_vm_shadow_init(&shadow_arrays[_sai]);\n")
                .append("    vf = 0xA5C35A1Fu;\n")
                .append("    cm_i32_a = 0; cm_i32_b = 0; cm_i32_t = 0;\n")
                .append("    cm_i64_a = 0; cm_i64_b = 0; cm_i64_t = 0;\n")
                .append("    aide_vm_noise = ").append(String.format("0x%016XULL", initNoise)).append(";\n")
                .append("    aide_path_hash = aide_vm_noise ^ 0xC13FA9A902A6328FULL;\n")
                .append("    aide_stack_key = ((uint64_t)bc_len << 32) ^ aide_path_hash ^ 0x9E3779B97F4A7C15ULL;\n")
                .append("    aide_dispatch_tick = 0;\n")
                .append("    aide_key_chain = ").append(String.format("0x%016XULL", initKeyChain)).append(";\n");
        if (flag) {
            sb.append("    nbsp_perop_reset();\n");
        }
        sb.append("    (void)thiz;\n\n")
                .append("    ").append(text100).append("_dispatch:\n")
                .append("    ").append(text100).append("_loop:\n")
                .append("    if (pc < bc || (uint32_t)(pc - bc) >= bc_len) {\n")
                .append("        aide_vm_last_reason = 40u; aide_vm_last_mid = (uint32_t)(pc - bc); aide_vm_last_argc = bc_len; aide_vm_last_sp = (uint32_t)sp;\n")
                .append("        log_debug(\"[VM] PC oob\\n\");\n")
                .append("        aide_vm_shadow_sync_all(env, shadow_arrays, 16);\n");
        if (hasBlob) {
            sb.append("        if (aide_vmp_bc_release != NULL) aide_vmp_bc_release();\n");
        }
        sb.append("        return VM_STATE_EXCEPTION;\n")
                .append("    }\n")
                .append("    {\n")
                .append("        const uint8_t *op_pc = pc;\n")
                .append("        uint8_t op = ").append(text100).append("_op_opcode(bc, op_pc);\n")
                .append("        pc++;\n")
                .append("        vf ^= ((uint32_t)op * 0x45D9F3Bu) ^ ((uint32_t)(pc - bc) << 7);\n")
                .append("        vf = (vf << 5) | (vf >> 27);\n")
                .append("        aide_vm_noise ^= ((uint64_t)(op ^ (uint8_t)vf) << ((aide_dispatch_tick & 7u) * 8u)) + 0x9E3779B97F4A7C15ULL;\n")
                .append("        aide_vm_noise = (aide_vm_noise << 9) | (aide_vm_noise >> 55);\n")
                .append("        aide_dispatch_tick++;\n")
                .append("        aide_key_chain ^= ((uint64_t)op << 32) | (uint64_t)vf;\n")
                .append("        aide_key_chain *= ").append(String.format("0x%016XULL", deriveMul)).append(";\n")
                .append("        aide_key_chain ^= aide_key_chain >> 29;\n");
        if (flag) {
            sb.append("        if ((aide_dispatch_tick & AIDE_VMP_PEROP_SAMPLE_MASK) == 0u && nbsp_perop_check_v(method_variant_id) != 0) {\n");
            if (hasBlob) {
                sb.append("            if (aide_vmp_bc_release != NULL) aide_vmp_bc_release();\n");
            }
            sb.append("            return VM_STATE_EXCEPTION;\n")
                    .append("        }\n");
        }
        sb.append("        uint64_t _dt = ").append(text100).append("_derive(op, vf, aide_dispatch_tick);\n")
                .append("        uint32_t _dh = (uint32_t)(_dt >> 32) ^ (uint32_t)_dt;\n");
        java.util.ArrayList<VmDispatcherSourceEmitter.VmHandlerTemplate> ordered = new java.util.ArrayList<>(buildHandlerTemplatesWithMask(opcodePermutationTable, hasBlob, text100 + "_op", flags));
        ordered.sort(java.util.Comparator.comparingLong(c -> finalizeSplitMixWord(c.order() ^ seedNext ^ 2685821657736338717L)));
        int decoyCount = 0;
        for (int i = 0; i < ordered.size(); i++) {
            VmDispatcherSourceEmitter.VmHandlerTemplate c = ordered.get(i);
            int op = c.opcode();
            long caseSeed = finalizeSplitMixWord(seedAlt ^ ((long) op << 40) ^ -1800455987208640293L);
            if (i > 0 && (i % 3) == 0 && decoyCount < 12) {
                long decoy = finalizeSplitMixWord(caseSeed ^ (-2401050966603333632L | (long) decoyCount));
                decoyCount++;
                sb.append("        else if ((_dh ^ 0x")
                        .append(String.format("%08X", (int) (decoy >>> 32)))
                        .append("u) == 0x")
                        .append(String.format("%08X", (int) decoy))
                        .append("u) { vf ^= (uint32_t)aide_vm_noise; aide_vm_noise = (aide_vm_noise << 17) | (aide_vm_noise >> 47); }\n");
            }
            long dt = deriveBlockKey(op, seedAlt, seedNext);
            long kx = finalizeSplitMixWord(caseSeed ^ -7046029254386353131L);
            sb.append(i == 0 ? "        if (_dt == 0x" : "        else if (_dt == 0x")
                    .append(String.format("%016X", dt)).append("ULL) {\n")
                    .append("            aide_key_chain ^= 0x").append(String.format("%016X", kx)).append("ULL;\n")
                    .append("            ").append(String.join(" ", c.bodyFragments())).append("\n")
                    .append("        }\n");
        }
        sb.append("        else {\n")
                .append("            log_debug(\"[VM] trap op 0x%02X\\n\", (unsigned)op);\n");
        if (hasBlob) {
            sb.append("            if (aide_vmp_bc_release != NULL) aide_vmp_bc_release();\n");
        }
        sb.append("            return VM_STATE_EXCEPTION;\n")
                .append("        }\n")
                .append("    }\n")
                .append("    goto ").append(text100).append("_loop;\n")
                .append("}\n\n")
                .append(emitDispatcherContextUndefs());
        return sb.toString();
    }

    public static String renderDispatcherBody(String text100, OpcodePermutationTable opcodePermutationTable, VmDispatcherSourceEmitter.MethodDispatchMetadata methodDispatchMetadata) {
        return renderDispatcherBody(text100, opcodePermutationTable, methodDispatchMetadata, false);
    }

    private static int emitMbaBitAnd(int text100, int count) {
        return (text100 + count) & 255;
    }

    public static String readFullVmRuntimeCSource() {
        return vmBody("IoOI");
    }

    private static int selectMbaIndex(int count, long seed, String opName, int canonical) {
        if (count <= 1) {
            return 0;
        }
        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            byte[] b8 = new byte[8];
            for (int i = 0; i < 8; i++) {
                b8[i] = (byte) (seed >>> (56 - i * 8));
            }
            md.update(b8);
            md.update(opName.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            byte[] b4 = new byte[4];
            for (int i = 0; i < 4; i++) {
                b4[i] = (byte) (canonical >>> (24 - i * 8));
            }
            md.update(b4);
            byte[] d = md.digest();
            int v = ((d[0] & 0xFF) << 24)
                    | ((d[1] & 0xFF) << 16)
                    | ((d[2] & 0xFF) << 8)
                    | (d[3] & 0xFF);
            return Math.floorMod(v, count);
        } catch (java.security.NoSuchAlgorithmException e) {
            return 0;
        }
    }

    private static String selectVmMba(String opName, long seed, int canonical) {
        switch (opName) {
            case "IADD": {
                String x = "((uint32_t)a)", y = "((uint32_t)b)";
                switch (selectMbaIndex(6, seed, "IADD", canonical)) {
                    case 0:
                        return "(" + x + " + " + y + ")";
                    case 1:
                        return "((" + x + " ^ " + y + ") + ((" + x + " & " + y + ") << 1))";
                    case 2:
                        return "((" + x + " | " + y + ") + (" + x + " & " + y + "))";
                    case 3:
                        return "(((" + x + " | " + y + ") << 1) - (" + x + " ^ " + y + "))";
                    case 4:
                        return "(2u * (" + x + " | " + y + ") - (" + x + " ^ " + y + "))";
                    default:
                        return "((" + x + " - (~" + y + ")) - 1u)";
                }
            }
            case "ISUB": {
                String x = "((uint32_t)a)", y = "((uint32_t)b)";
                switch (selectMbaIndex(3, seed, "ISUB", canonical)) {
                    case 0:
                        return "(" + x + " - " + y + ")";
                    case 1:
                        return "((" + x + " ^ " + y + ") - ((~" + x + " & " + y + ") << 1))";
                    default:
                        return "(" + x + " + (~" + y + ") + 1u)";
                }
            }
            case "IAND": {
                switch (selectMbaIndex(3, seed, "IAND", canonical)) {
                    case 0:
                        return "(a & b)";
                    case 1:
                        return "((a + b - (a | b)))";
                    default:
                        return "((a | b) - (a ^ b))";
                }
            }
            case "IOR": {
                switch (selectMbaIndex(4, seed, "IOR", canonical)) {
                    case 0:
                        return "(a | b)";
                    case 1:
                        return "((a ^ b) + (a & b))";
                    case 2:
                        return "((a + b) - (a & b))";
                    default:
                        return "(a + (~a & b))";
                }
            }
            default: {
                switch (selectMbaIndex(5, seed, "IXOR", canonical)) {
                    case 0:
                        return "(a ^ b)";
                    case 1:
                        return "((a | b) - (a & b))";
                    case 2:
                        return "((a | b) & ~(a & b))";
                    case 3:
                        return "((a & ~b) | (~a & b))";
                    default:
                        return "((a + b) - 2u * (a & b))";
                }
            }
        }
    }

    private static List<String> wrapPathHashFragments(List<String> frags, long seed) {
        java.util.ArrayList<String> out = new java.util.ArrayList<>(frags.size());
        for (int i = 0; i < frags.size(); i++) {
            long ph = finalizeSplitMixWord(seed ^ ((long) i * -7046029254386353131L));
            int count = 3 + (int) (ph & 7L);
            int r1 = 7 + (int) ((ph >>> 8) & 7L);
            long m2 = (ph >>> 32) & 0x7FFFFL;
            out.add(String.format(
                    "aide_path_hash ^= 0x%016XULL + ((uint64_t)(uint32_t)(pc - bc) << %d); "
                            + "aide_vm_noise = (aide_vm_noise << %d) | (aide_vm_noise >> %d); "
                            + "%s "
                            + "if (((uint32_t)(aide_path_hash ^ aide_key_chain) & 0x7FFFFu) == 0x%05Xu) { vf ^= (uint32_t)aide_vm_noise; }",
                    ph, count, r1, 64 - r1, frags.get(i), m2));
        }
        return out;
    }

    private static String renderVmCanonicalBody(int canonical, long seed, String prefix, String dispBase) {
        int variant = (int) (finalizeSplitMixWord(seed ^ ((long) canonical << 32) ^ -7723592293110705685L) & 3L);
        switch (canonical) {
            case 0:
                return "/* nop */ ;";
            case 1:
                return "if (sp >= stack_cap) return VM_STATE_EXCEPTION; stack[sp++].i = " + prefix + "_i32(bc, pc); pc += 4;";
            case 2:
                return "if (sp >= stack_cap) return VM_STATE_EXCEPTION; stack[sp++].j = " + prefix + "_i64(bc, pc); pc += 8;";
            case 3:
                return "if (sp >= stack_cap) return VM_STATE_EXCEPTION; stack[sp++].f = " + prefix + "_f32(bc, pc); pc += 4;";
            case 4:
                return "if (sp >= stack_cap) return VM_STATE_EXCEPTION; stack[sp++].d = " + prefix + "_f64(bc, pc); pc += 8;";
            case 5:
                return "if (sp >= stack_cap) return VM_STATE_EXCEPTION; stack[sp++].l = NULL;";
            case 6:
                return "{ uint8_t r = " + prefix + "_u8(bc, pc, 0u, 1u); pc++; if ((int)r >= local_count || sp >= stack_cap) { aide_vm_last_reason=((int)r >= local_count)?30u:31u; aide_vm_last_mid=r; aide_vm_last_argc=(uint32_t)local_count; return VM_STATE_EXCEPTION; } stack[sp++] = locals[r]; }";
            case 7:
                return "{ uint8_t r = " + prefix + "_u8(bc, pc, 0u, 1u); pc++; int16_t inc = " + prefix + "_i16(bc, pc); pc += 2; if ((int)r >= local_count) { aide_vm_last_reason=34u; aide_vm_last_mid=r; aide_vm_last_argc=(uint32_t)local_count; return VM_STATE_EXCEPTION; } locals[r].i += (jint)inc; vf=" + prefix + "_vf_i32(locals[r].i, vf); }";
            case 8:
                return "{ uint8_t r = " + prefix + "_u8(bc, pc, 0u, 1u); pc++; if ((int)r >= local_count || sp <= 0) { aide_vm_last_reason=((int)r >= local_count)?32u:33u; aide_vm_last_mid=r; aide_vm_last_argc=(uint32_t)local_count; return VM_STATE_EXCEPTION; } locals[r] = stack[--sp]; }";
            case 9:
                return "{ uint8_t n = " + prefix + "_u8(bc, pc, 0u, 1u); pc++; if (sp < (int)n) return VM_STATE_EXCEPTION; sp -= (int)n; }";
            case 10:
                return "{ uint8_t w=" + prefix + "_u8(bc, pc, 0u, 1u); pc++; uint32_t skip=(w&3u)==0u?2u:((w&3u)==1u?4u:8u); vf^=(uint32_t)" + prefix + "_u8(bc, pc, 0u, skip); pc+=skip; }";
            case 11:
                return "{ uint32_t k=(uint32_t)" + prefix + "_i32(bc, pc); pc+=4; uint32_t r=(k ^ vf ^ (uint32_t)aide_vm_noise ^ (aide_dispatch_tick * 0x45D9F3Bu)); vf ^= (r << ((r & 7u) + 1u)) | (r >> (31u - (r & 7u))); aide_vm_noise ^= ((uint64_t)r << ((k >> 29u) & 7u)) + 0xD6E8FEB86659FD93ULL; aide_vm_noise = (aide_vm_noise << 11) | (aide_vm_noise >> 53); }";
            case 12:
                return "if (sp < 1 || sp >= stack_cap) return VM_STATE_EXCEPTION; stack[sp] = stack[sp-1]; sp++;";
            case 13:
                return "if (sp < 2 || sp >= stack_cap) return VM_STATE_EXCEPTION; { StackValue v1=stack[sp-1], v2=stack[sp-2]; stack[sp-2]=v1; stack[sp-1]=v2; stack[sp++]=v1; }";
            case 14:
                return "{ uint8_t _f=" + prefix + "_u8(bc,pc,0u,1u); pc++; if(_f==0){if(sp<3||sp>=stack_cap)return VM_STATE_EXCEPTION;StackValue v1=stack[sp-1],v2=stack[sp-2],v3=stack[sp-3];stack[sp-3]=v1;stack[sp-2]=v3;stack[sp-1]=v2;stack[sp++]=v1;}else if(_f==1){if(sp<2||sp>=stack_cap)return VM_STATE_EXCEPTION;StackValue v1=stack[sp-1],v2=stack[sp-2];stack[sp-2]=v1;stack[sp-1]=v2;stack[sp++]=v1;}else return VM_STATE_EXCEPTION; }";
            case 15:
                return "{ uint8_t _f=" + prefix + "_u8(bc,pc,0u,1u); pc++; if(_f==0){if(sp<2||sp+2>stack_cap)return VM_STATE_EXCEPTION;StackValue v1=stack[sp-1],v2=stack[sp-2];stack[sp++]=v2;stack[sp++]=v1;}else if(_f==1){if(sp<1||sp>=stack_cap)return VM_STATE_EXCEPTION;stack[sp]=stack[sp-1];sp++;}else return VM_STATE_EXCEPTION; }";
            case 16:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { jint a=stack[sp-1].i, b=stack[sp].i; stack[sp-1].i = (jint)" + selectVmMba("IADD", seed, 16) + "; vf=" + prefix + "_vf_add_i32(a, b, vf); " + prefix + "_pollute_cpu_flags(vf, aide_dispatch_tick); }";
            case 17:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { jint a=stack[sp-1].i, b=stack[sp].i; stack[sp-1].i = (jint)" + selectVmMba("ISUB", seed, 17) + "; vf=" + prefix + "_vf_sub_i32(a, b, vf); " + prefix + "_pollute_cpu_flags(vf, aide_dispatch_tick); }";
            case 18:
                switch (variant & 3) {
                    case 0:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i; stack[sp-1].i = (jint)(a * b); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                    case 1:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i; stack[sp-1].i = (jint)((a & 0xFFFFu) * b + ((a >> 16) * b << 16)); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                    case 2:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i; stack[sp-1].i = (jint)(b * a); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                    default:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i; stack[sp-1].i = (jint)((a * (b ^ 0u)) + ((a & b) & 0u)); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                }
            case 19:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { jint a=stack[sp-1].i,b=stack[sp].i; if (b == 0) { vm_throw_arith(env, \"/ by zero\"); { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } else { stack[sp-1].i = (a == (jint)0x80000000 && b == -1) ? a : (a / b); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); } }";
            case 20:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { jint a=stack[sp-1].i,b=stack[sp].i; if (b == 0) { vm_throw_arith(env, \"/ by zero\"); { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } else { stack[sp-1].i = (a == (jint)0x80000000 && b == -1) ? 0 : (a % b); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); } }";
            case 21:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i; stack[sp-1].i = (jint)" + selectVmMba("IAND", seed, 21) + "; vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
            case 22:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i; stack[sp-1].i = (jint)" + selectVmMba("IOR", seed, 22) + "; vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
            case 23:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i; stack[sp-1].i = (jint)" + selectVmMba("IXOR", seed, 23) + "; vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
            case 24:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].i = stack[sp-1].i << (stack[sp].i & 0x1F); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf);";
            case 25:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].i = stack[sp-1].i >> (stack[sp].i & 0x1F); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf);";
            case 26:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].i = (jint)((uint32_t)stack[sp-1].i >> (stack[sp].i & 0x1F)); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf);";
            case 27:
                switch (variant & 3) {
                    case 0:
                        return "if (sp < 1) return VM_STATE_EXCEPTION; { uint32_t a=(uint32_t)stack[sp-1].i; stack[sp-1].i = (jint)(~a + 1u); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                    case 1:
                        return "if (sp < 1) return VM_STATE_EXCEPTION; { uint32_t a=(uint32_t)stack[sp-1].i; stack[sp-1].i = (jint)(0u - a); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                    case 2:
                        return "if (sp < 1) return VM_STATE_EXCEPTION; { uint32_t a=(uint32_t)stack[sp-1].i; stack[sp-1].i = (jint)((a ^ 0xFFFFFFFFu) + 1u); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                    default:
                        return "if (sp < 1) return VM_STATE_EXCEPTION; { uint32_t a=(uint32_t)stack[sp-1].i; stack[sp-1].i = (jint)(~(a - 1u)); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                }
            case 32:
                switch (variant & 3) {
                    case 0:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)((a ^ b) + ((a & b) << 1)); vf=" + prefix + "_vf_i32((jint)(((uint64_t)stack[sp-1].j) ^ (((uint64_t)stack[sp-1].j) >> 32)), vf); }";
                    case 1:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)(a + (b ^ 0ull)); vf=" + prefix + "_vf_i32((jint)(((uint64_t)stack[sp-1].j) ^ (((uint64_t)stack[sp-1].j) >> 32)), vf); }";
                    case 2:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)(b + a); vf=" + prefix + "_vf_i32((jint)(((uint64_t)stack[sp-1].j) ^ (((uint64_t)stack[sp-1].j) >> 32)), vf); }";
                    default:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)((a | b) + (a & b)); vf=" + prefix + "_vf_i32((jint)(((uint64_t)stack[sp-1].j) ^ (((uint64_t)stack[sp-1].j) >> 32)), vf); }";
                }
            case 33:
                switch (variant & 3) {
                    case 0:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)(a + (~b) + 1ull); vf=" + prefix + "_vf_i32((jint)(((uint64_t)stack[sp-1].j) ^ (((uint64_t)stack[sp-1].j) >> 32)), vf); }";
                    case 1:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)(a - (b ^ 0ull)); vf=" + prefix + "_vf_i32((jint)(((uint64_t)stack[sp-1].j) ^ (((uint64_t)stack[sp-1].j) >> 32)), vf); }";
                    case 2:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)((a ^ b) - ((~a & b) << 1)); vf=" + prefix + "_vf_i32((jint)(((uint64_t)stack[sp-1].j) ^ (((uint64_t)stack[sp-1].j) >> 32)), vf); }";
                    default:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)(a + (~(b - 1ull))); vf=" + prefix + "_vf_i32((jint)(((uint64_t)stack[sp-1].j) ^ (((uint64_t)stack[sp-1].j) >> 32)), vf); }";
                }
            case 34:
                switch (variant & 3) {
                    case 0:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)(a * b); vf=" + prefix + "_vf_i32((jint)(((uint64_t)stack[sp-1].j) ^ (((uint64_t)stack[sp-1].j) >> 32)), vf); }";
                    case 1:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)((a & 0xFFFFFFFFull) * b + ((a >> 32) * b << 32)); vf=" + prefix + "_vf_i32((jint)(((uint64_t)stack[sp-1].j) ^ (((uint64_t)stack[sp-1].j) >> 32)), vf); }";
                    case 2:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)(b * a); vf=" + prefix + "_vf_i32((jint)(((uint64_t)stack[sp-1].j) ^ (((uint64_t)stack[sp-1].j) >> 32)), vf); }";
                    default:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)((a * (b ^ 0ull)) + ((a & b) & 0ull)); vf=" + prefix + "_vf_i32((jint)(((uint64_t)stack[sp-1].j) ^ (((uint64_t)stack[sp-1].j) >> 32)), vf); }";
                }
            case 35:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { jlong a=stack[sp-1].j,b=stack[sp].j; if (b == 0) { vm_throw_arith(env, \"/ by zero\"); { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } else { stack[sp-1].j = (a == (jlong)0x8000000000000000ULL && b == -1) ? a : (a / b); vf=" + prefix + "_vf_i32((jint)(((uint64_t)stack[sp-1].j) ^ (((uint64_t)stack[sp-1].j) >> 32)), vf); } }";
            case 36:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { jlong a=stack[sp-1].j,b=stack[sp].j; if (b == 0) { vm_throw_arith(env, \"/ by zero\"); { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } else { stack[sp-1].j = (a == (jlong)0x8000000000000000ULL && b == -1) ? 0 : (a % b); vf=" + prefix + "_vf_i32((jint)(((uint64_t)stack[sp-1].j) ^ (((uint64_t)stack[sp-1].j) >> 32)), vf); } }";
            case 37:
                switch (variant & 3) {
                    case 0:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)(a & b); vf=" + prefix + "_vf_i32((jint)(((uint64_t)stack[sp-1].j) ^ (((uint64_t)stack[sp-1].j) >> 32)), vf); }";
                    case 1:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)~(~a | ~b); vf=" + prefix + "_vf_i32((jint)(((uint64_t)stack[sp-1].j) ^ (((uint64_t)stack[sp-1].j) >> 32)), vf); }";
                    case 2:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)((a ^ ~b) & b); vf=" + prefix + "_vf_i32((jint)(((uint64_t)stack[sp-1].j) ^ (((uint64_t)stack[sp-1].j) >> 32)), vf); }";
                    default:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)(b & a); vf=" + prefix + "_vf_i32((jint)(((uint64_t)stack[sp-1].j) ^ (((uint64_t)stack[sp-1].j) >> 32)), vf); }";
                }
            case 38:
                switch (variant & 3) {
                    case 0:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)(a | b); vf=" + prefix + "_vf_i32((jint)(((uint64_t)stack[sp-1].j) ^ (((uint64_t)stack[sp-1].j) >> 32)), vf); }";
                    case 1:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)~(~a & ~b); vf=" + prefix + "_vf_i32((jint)(((uint64_t)stack[sp-1].j) ^ (((uint64_t)stack[sp-1].j) >> 32)), vf); }";
                    case 2:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)((a & ~b) ^ b); vf=" + prefix + "_vf_i32((jint)(((uint64_t)stack[sp-1].j) ^ (((uint64_t)stack[sp-1].j) >> 32)), vf); }";
                    default:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)(b | a); vf=" + prefix + "_vf_i32((jint)(((uint64_t)stack[sp-1].j) ^ (((uint64_t)stack[sp-1].j) >> 32)), vf); }";
                }
            case 39:
                switch (variant & 3) {
                    case 0:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)(a ^ b); vf=" + prefix + "_vf_i32((jint)(((uint64_t)stack[sp-1].j) ^ (((uint64_t)stack[sp-1].j) >> 32)), vf); }";
                    case 1:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)((a | b) & ~(a & b)); vf=" + prefix + "_vf_i32((jint)(((uint64_t)stack[sp-1].j) ^ (((uint64_t)stack[sp-1].j) >> 32)), vf); }";
                    case 2:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)((a & ~b) | (~a & b)); vf=" + prefix + "_vf_i32((jint)(((uint64_t)stack[sp-1].j) ^ (((uint64_t)stack[sp-1].j) >> 32)), vf); }";
                    default:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)(b ^ a); vf=" + prefix + "_vf_i32((jint)(((uint64_t)stack[sp-1].j) ^ (((uint64_t)stack[sp-1].j) >> 32)), vf); }";
                }
            case 40:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].j = stack[sp-1].j << (stack[sp].i & 0x3F); vf=" + prefix + "_vf_i32((jint)(((uint64_t)stack[sp-1].j) ^ (((uint64_t)stack[sp-1].j) >> 32)), vf);";
            case 41:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].j = stack[sp-1].j >> (stack[sp].i & 0x3F); vf=" + prefix + "_vf_i32((jint)(((uint64_t)stack[sp-1].j) ^ (((uint64_t)stack[sp-1].j) >> 32)), vf);";
            case 42:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].j = (jlong)((uint64_t)stack[sp-1].j >> (stack[sp].i & 0x3F)); vf=" + prefix + "_vf_i32((jint)(((uint64_t)stack[sp-1].j) ^ (((uint64_t)stack[sp-1].j) >> 32)), vf);";
            case 43:
                switch (variant & 3) {
                    case 0:
                        return "if (sp < 1) return VM_STATE_EXCEPTION; { uint64_t a=(uint64_t)stack[sp-1].j; stack[sp-1].j = (jlong)(~a + 1ull); vf=" + prefix + "_vf_i32((jint)(((uint64_t)stack[sp-1].j) ^ (((uint64_t)stack[sp-1].j) >> 32)), vf); }";
                    case 1:
                        return "if (sp < 1) return VM_STATE_EXCEPTION; { uint64_t a=(uint64_t)stack[sp-1].j; stack[sp-1].j = (jlong)(0ull - a); vf=" + prefix + "_vf_i32((jint)(((uint64_t)stack[sp-1].j) ^ (((uint64_t)stack[sp-1].j) >> 32)), vf); }";
                    case 2:
                        return "if (sp < 1) return VM_STATE_EXCEPTION; { uint64_t a=(uint64_t)stack[sp-1].j; stack[sp-1].j = (jlong)((a ^ 0xFFFFFFFFFFFFFFFFull) + 1ull); vf=" + prefix + "_vf_i32((jint)(((uint64_t)stack[sp-1].j) ^ (((uint64_t)stack[sp-1].j) >> 32)), vf); }";
                    default:
                        return "if (sp < 1) return VM_STATE_EXCEPTION; { uint64_t a=(uint64_t)stack[sp-1].j; stack[sp-1].j = (jlong)(~(a - 1ull)); vf=" + prefix + "_vf_i32((jint)(((uint64_t)stack[sp-1].j) ^ (((uint64_t)stack[sp-1].j) >> 32)), vf); }";
                }
            case 48:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].f = stack[sp-1].f + stack[sp].f;";
            case 49:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].f = stack[sp-1].f - stack[sp].f;";
            case 50:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].f = stack[sp-1].f * stack[sp].f;";
            case 51:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].f = stack[sp-1].f / stack[sp].f;";
            case 52:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].f = (jfloat)fmod(stack[sp-1].f, stack[sp].f);";
            case 53:
                return "if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].f = -stack[sp-1].f;";
            case 56:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].d = stack[sp-1].d + stack[sp].d;";
            case 57:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].d = stack[sp-1].d - stack[sp].d;";
            case 58:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].d = stack[sp-1].d * stack[sp].d;";
            case 59:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].d = stack[sp-1].d / stack[sp].d;";
            case 60:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].d = fmod(stack[sp-1].d, stack[sp].d);";
            case 61:
                return "if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].d = -stack[sp-1].d;";
            case 62:
                return "{ uint8_t _f=" + prefix + "_u8(bc,pc,0u,1u); pc++; if(_f==0){if(sp<3||sp+2>stack_cap)return VM_STATE_EXCEPTION;StackValue v1=stack[sp-1],v2=stack[sp-2],v3=stack[sp-3];stack[sp-3]=v2;stack[sp-2]=v1;stack[sp-1]=v3;stack[sp++]=v2;stack[sp++]=v1;}else if(_f==1){if(sp<2||sp>=stack_cap)return VM_STATE_EXCEPTION;StackValue v1=stack[sp-1],v2=stack[sp-2];stack[sp-2]=v1;stack[sp-1]=v2;stack[sp++]=v1;}else return VM_STATE_EXCEPTION; }";
            case 63:
                return "{ uint8_t _f=" + prefix + "_u8(bc,pc,0u,1u); pc++; if(_f==0){if(sp<4||sp+2>stack_cap)return VM_STATE_EXCEPTION;StackValue v1=stack[sp-1],v2=stack[sp-2],v3=stack[sp-3],v4=stack[sp-4];stack[sp-4]=v2;stack[sp-3]=v1;stack[sp-2]=v4;stack[sp-1]=v3;stack[sp++]=v2;stack[sp++]=v1;}else if(_f==1){if(sp<3||sp+2>stack_cap)return VM_STATE_EXCEPTION;StackValue v1=stack[sp-1],v2=stack[sp-2],v3=stack[sp-3];stack[sp-3]=v2;stack[sp-2]=v1;stack[sp-1]=v3;stack[sp++]=v2;stack[sp++]=v1;}else if(_f==2){if(sp<3||sp>=stack_cap)return VM_STATE_EXCEPTION;StackValue v1=stack[sp-1],v2=stack[sp-2],v3=stack[sp-3];stack[sp-3]=v1;stack[sp-2]=v3;stack[sp-1]=v2;stack[sp++]=v1;}else if(_f==3){if(sp<2||sp>=stack_cap)return VM_STATE_EXCEPTION;StackValue v1=stack[sp-1],v2=stack[sp-2];stack[sp-2]=v1;stack[sp-1]=v2;stack[sp++]=v1;}else return VM_STATE_EXCEPTION; }";
            case 64:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { jlong x=stack[sp-1].j,y=stack[sp].j; stack[sp-1].i = x>y?1:(x==y?0:-1); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
            case 65:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { jfloat x=stack[sp-1].f,y=stack[sp].f; if (x>y) stack[sp-1].i=1; else if (x==y) stack[sp-1].i=0; else if (x<y) stack[sp-1].i=-1; else stack[sp-1].i=-1; vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
            case 66:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { jfloat x=stack[sp-1].f,y=stack[sp].f; if (x>y) stack[sp-1].i=1; else if (x==y) stack[sp-1].i=0; else if (x<y) stack[sp-1].i=-1; else stack[sp-1].i=1; vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
            case 67:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { jdouble x=stack[sp-1].d,y=stack[sp].d; if (x>y) stack[sp-1].i=1; else if (x==y) stack[sp-1].i=0; else if (x<y) stack[sp-1].i=-1; else stack[sp-1].i=-1; vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
            case 68:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { jdouble x=stack[sp-1].d,y=stack[sp].d; if (x>y) stack[sp-1].i=1; else if (x==y) stack[sp-1].i=0; else if (x<y) stack[sp-1].i=-1; else stack[sp-1].i=1; vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
            case 80:
                return "if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].j = (jlong)stack[sp-1].i;";
            case 81:
                return "if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].f = (jfloat)stack[sp-1].i;";
            case 82:
                return "if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].d = (jdouble)stack[sp-1].i;";
            case 83:
                return "if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].i = (jint)stack[sp-1].j;";
            case 84:
                return "if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].f = (jfloat)stack[sp-1].j;";
            case 85:
                return "if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].d = (jdouble)stack[sp-1].j;";
            case 86:
                return "if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].i = (jint)stack[sp-1].f;";
            case 87:
                return "if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].j = (jlong)stack[sp-1].f;";
            case 88:
                return "if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].d = (jdouble)stack[sp-1].f;";
            case 89:
                return "if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].i = (jint)stack[sp-1].d;";
            case 90:
                return "if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].j = (jlong)stack[sp-1].d;";
            case 91:
                return "if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].f = (jfloat)stack[sp-1].d;";
            case 92:
                return "if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].i = (jint)(jbyte)stack[sp-1].i;";
            case 93:
                return "if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].i = (jint)(jchar)stack[sp-1].i;";
            case 94:
                return "if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].i = (jint)(jshort)stack[sp-1].i;";
            case 95:
                return "if (sp < 2) return VM_STATE_EXCEPTION; { StackValue t=stack[sp-1]; stack[sp-1]=stack[sp-2]; stack[sp-2]=t; }";
            case 96:
                return "{ uint16_t t=" + prefix + "_u16(bc, pc); pc=bc+t; }";
            case 97:
                return "if (sp < 1) return VM_STATE_EXCEPTION; { jint v=stack[--sp].i; vf=" + prefix + "_vf_i32(v, vf); uint16_t t=" + prefix + "_u16(bc, pc); pc+=2; if (v == 0) pc=bc+t; }";
            case 98:
                return "if (sp < 1) return VM_STATE_EXCEPTION; { jint v=stack[--sp].i; vf=" + prefix + "_vf_i32(v, vf); uint16_t t=" + prefix + "_u16(bc, pc); pc+=2; if (v != 0) pc=bc+t; }";
            case 99:
                return "if (sp < 1) return VM_STATE_EXCEPTION; { jint v=stack[--sp].i; vf=" + prefix + "_vf_i32(v, vf); uint16_t t=" + prefix + "_u16(bc, pc); pc+=2; if (v < 0) pc=bc+t; }";
            case 100:
                return "if (sp < 1) return VM_STATE_EXCEPTION; { jint v=stack[--sp].i; vf=" + prefix + "_vf_i32(v, vf); uint16_t t=" + prefix + "_u16(bc, pc); pc+=2; if (v >= 0) pc=bc+t; }";
            case 101:
                return "if (sp < 1) return VM_STATE_EXCEPTION; { jint v=stack[--sp].i; vf=" + prefix + "_vf_i32(v, vf); uint16_t t=" + prefix + "_u16(bc, pc); pc+=2; if (v > 0) pc=bc+t; }";
            case 102:
                return "if (sp < 1) return VM_STATE_EXCEPTION; { jint v=stack[--sp].i; vf=" + prefix + "_vf_i32(v, vf); uint16_t t=" + prefix + "_u16(bc, pc); pc+=2; if (v <= 0) pc=bc+t; }";
            case 103:
                return "if (sp < 2) return VM_STATE_EXCEPTION; { jint b=stack[--sp].i,a=stack[--sp].i; vf=" + prefix + "_vf_cmp_i32(a,b,vf); uint16_t t=" + prefix + "_u16(bc, pc); pc+=2; if (a == b) pc=bc+t; }";
            case 104:
                return "if (sp < 2) return VM_STATE_EXCEPTION; { jint b=stack[--sp].i,a=stack[--sp].i; vf=" + prefix + "_vf_cmp_i32(a,b,vf); uint16_t t=" + prefix + "_u16(bc, pc); pc+=2; if (a != b) pc=bc+t; }";
            case 105:
                return "if (sp < 2) return VM_STATE_EXCEPTION; { jint b=stack[--sp].i,a=stack[--sp].i; vf=" + prefix + "_vf_cmp_i32(a,b,vf); uint16_t t=" + prefix + "_u16(bc, pc); pc+=2; if (a < b) pc=bc+t; }";
            case 106:
                return "if (sp < 2) return VM_STATE_EXCEPTION; { jint b=stack[--sp].i,a=stack[--sp].i; vf=" + prefix + "_vf_cmp_i32(a,b,vf); uint16_t t=" + prefix + "_u16(bc, pc); pc+=2; if (a >= b) pc=bc+t; }";
            case 107:
                return "if (sp < 2) return VM_STATE_EXCEPTION; { jint b=stack[--sp].i,a=stack[--sp].i; vf=" + prefix + "_vf_cmp_i32(a,b,vf); uint16_t t=" + prefix + "_u16(bc, pc); pc+=2; if (a > b) pc=bc+t; }";
            case 108:
                return "if (sp < 2) return VM_STATE_EXCEPTION; { jint b=stack[--sp].i,a=stack[--sp].i; vf=" + prefix + "_vf_cmp_i32(a,b,vf); uint16_t t=" + prefix + "_u16(bc, pc); pc+=2; if (a <= b) pc=bc+t; }";
            case 109:
                return "if (sp < 2) return VM_STATE_EXCEPTION; { jobject b=stack[--sp].l,a=stack[--sp].l; uint16_t t=" + prefix + "_u16(bc, pc); pc+=2; if ((*env)->IsSameObject(env,a,b)) pc=bc+t; }";
            case 110:
                return "if (sp < 2) return VM_STATE_EXCEPTION; { jobject b=stack[--sp].l,a=stack[--sp].l; uint16_t t=" + prefix + "_u16(bc, pc); pc+=2; if (!(*env)->IsSameObject(env,a,b)) pc=bc+t; }";
            case 111:
                return "if (sp < 1) return VM_STATE_EXCEPTION; { jobject v=stack[--sp].l; uint16_t t=" + prefix + "_u16(bc, pc); pc+=2; if (v==NULL) pc=bc+t; }";
            case 112:
                return "if (sp < 1) return VM_STATE_EXCEPTION; { jobject v=stack[--sp].l; uint16_t t=" + prefix + "_u16(bc, pc); pc+=2; if (v!=NULL) pc=bc+t; }";
            case 113:
                return "if (sp < 1) return VM_STATE_EXCEPTION; { jint key=stack[--sp].i; uint16_t tableId=" + prefix + "_u16(bc, pc); pc+=2; const uint8_t *tp=bc+tableId; uint16_t deflt=" + prefix + "_u16(bc, tp); tp+=2; int32_t low=" + prefix + "_i32(bc, tp); tp+=4; int32_t high=" + prefix + "_i32(bc, tp); tp+=4; if (key<low||key>high) pc=bc+deflt; else pc=bc+" + prefix + "_u16(bc, tp+(key-low)*2); }";
            case 114:
                return "if (sp < 1) return VM_STATE_EXCEPTION; { jint key=stack[--sp].i; uint16_t tableId=" + prefix + "_u16(bc, pc); pc+=2; const uint8_t *tp=bc+tableId; uint16_t deflt=" + prefix + "_u16(bc, tp); tp+=2; uint16_t count=" + prefix + "_u16(bc, tp); tp+=2; uint16_t target=deflt; for (uint16_t i=0;i<count;i++) { int32_t k=" + prefix + "_i32(bc, tp); tp+=4; uint16_t t=" + prefix + "_u16(bc, tp); tp+=2; if (k==key) { target=t; break; } } pc=bc+target; }";
            case 115:
                return "if (sp < 2) return VM_STATE_EXCEPTION; { jint idx=stack[--sp].i; jintArray arr=(jintArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, \"array null\"); { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } if (sp>=stack_cap) return VM_STATE_EXCEPTION; StackValue v; memset(&v,0,sizeof(v)); if (aide_vm_shadow_load(env, shadow_arrays, 16, (jarray)arr, 'I', idx, &v) != VM_STATE_OK) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } stack[sp++].i=v.i; }";
            case 116:
                return "if (sp < 2) return VM_STATE_EXCEPTION; { jint idx=stack[--sp].i; jlongArray arr=(jlongArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, \"array null\"); { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } if (sp>=stack_cap) return VM_STATE_EXCEPTION; StackValue v; memset(&v,0,sizeof(v)); if (aide_vm_shadow_load(env, shadow_arrays, 16, (jarray)arr, 'J', idx, &v) != VM_STATE_OK) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } stack[sp++].j=v.j; }";
            case 117:
                return "if (sp < 2) return VM_STATE_EXCEPTION; { jint idx=stack[--sp].i; jfloatArray arr=(jfloatArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, \"array null\"); { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } if (sp>=stack_cap) return VM_STATE_EXCEPTION; StackValue v; memset(&v,0,sizeof(v)); if (aide_vm_shadow_load(env, shadow_arrays, 16, (jarray)arr, 'F', idx, &v) != VM_STATE_OK) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } stack[sp++].f=v.f; }";
            case 118:
                return "if (sp < 2) return VM_STATE_EXCEPTION; { jint idx=stack[--sp].i; jdoubleArray arr=(jdoubleArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, \"array null\"); { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } if (sp>=stack_cap) return VM_STATE_EXCEPTION; StackValue v; memset(&v,0,sizeof(v)); if (aide_vm_shadow_load(env, shadow_arrays, 16, (jarray)arr, 'D', idx, &v) != VM_STATE_OK) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } stack[sp++].d=v.d; }";
            case 119:
                return "if (sp < 2) return VM_STATE_EXCEPTION; { jint idx=stack[--sp].i; jobjectArray arr=(jobjectArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, \"array null\"); { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } if (sp>=stack_cap) return VM_STATE_EXCEPTION; jobject v=(*env)->GetObjectArrayElement(env, arr, idx); if ((*env)->ExceptionCheck(env)) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } stack[sp++].l=v; }";
            case 120:
                return "if (sp < 2) return VM_STATE_EXCEPTION; { jint idx=stack[--sp].i; jbyteArray arr=(jbyteArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, \"array null\"); { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } if (sp>=stack_cap) return VM_STATE_EXCEPTION; StackValue v; memset(&v,0,sizeof(v)); uint8_t tag=aide_is_boolean_array(env,(jarray)arr)?'Z':'B'; if (aide_vm_shadow_load(env, shadow_arrays, 16, (jarray)arr, tag, idx, &v) != VM_STATE_OK) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } stack[sp++].i=v.i; }";
            case 121:
                return "if (sp < 2) return VM_STATE_EXCEPTION; { jint idx=stack[--sp].i; jcharArray arr=(jcharArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, \"array null\"); { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } if (sp>=stack_cap) return VM_STATE_EXCEPTION; StackValue v; memset(&v,0,sizeof(v)); if (aide_vm_shadow_load(env, shadow_arrays, 16, (jarray)arr, 'C', idx, &v) != VM_STATE_OK) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } stack[sp++].i=v.i; }";
            case 122:
                return "if (sp < 2) return VM_STATE_EXCEPTION; { jint idx=stack[--sp].i; jshortArray arr=(jshortArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, \"array null\"); { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } if (sp>=stack_cap) return VM_STATE_EXCEPTION; StackValue v; memset(&v,0,sizeof(v)); if (aide_vm_shadow_load(env, shadow_arrays, 16, (jarray)arr, 'S', idx, &v) != VM_STATE_OK) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } stack[sp++].i=v.i; }";
            case 123:
                return "if (sp < 3) return VM_STATE_EXCEPTION; { StackValue v; memset(&v,0,sizeof(v)); v.i=stack[--sp].i; jint idx=stack[--sp].i; jintArray arr=(jintArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, \"array null\"); { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } if (aide_vm_shadow_store(env, shadow_arrays, 16, (jarray)arr, 'I', idx, v) != VM_STATE_OK) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } }";
            case 124:
                return "if (sp < 3) return VM_STATE_EXCEPTION; { StackValue v; memset(&v,0,sizeof(v)); v.j=stack[--sp].j; jint idx=stack[--sp].i; jlongArray arr=(jlongArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, \"array null\"); { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } if (aide_vm_shadow_store(env, shadow_arrays, 16, (jarray)arr, 'J', idx, v) != VM_STATE_OK) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } }";
            case 125:
                return "if (sp < 3) return VM_STATE_EXCEPTION; { StackValue v; memset(&v,0,sizeof(v)); v.f=stack[--sp].f; jint idx=stack[--sp].i; jfloatArray arr=(jfloatArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, \"array null\"); { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } if (aide_vm_shadow_store(env, shadow_arrays, 16, (jarray)arr, 'F', idx, v) != VM_STATE_OK) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } }";
            case 126:
                return "if (sp < 3) return VM_STATE_EXCEPTION; { StackValue v; memset(&v,0,sizeof(v)); v.d=stack[--sp].d; jint idx=stack[--sp].i; jdoubleArray arr=(jdoubleArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, \"array null\"); { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } if (aide_vm_shadow_store(env, shadow_arrays, 16, (jarray)arr, 'D', idx, v) != VM_STATE_OK) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } }";
            case 127:
                return "if (sp < 3) return VM_STATE_EXCEPTION; { jobject v=stack[--sp].l; jint idx=stack[--sp].i; jobjectArray arr=(jobjectArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, \"array null\"); { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); if ((*env)->ExceptionCheck(env)) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } (*env)->SetObjectArrayElement(env, arr, idx, v); if ((*env)->ExceptionCheck(env)) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } }";
            case 128:
                return "{ uint16_t bid=" + prefix + "_u16(bc, pc); pc+=2; if ((int)bid>=bridge_count) return VM_STATE_EXCEPTION; aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); if((*env)->ExceptionCheck(env)) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } bridges[bid](env,thiz,locals,stack,&sp,local_count,stack_cap,&vm_state); if (vm_state!=VM_STATE_OK) { uint32_t _epc=(uint32_t)((pc-2-1)-bc); int _exh=0; for(int _ei=0;_ei<ex_table_count;_ei++){if(_epc>=ex_table[_ei].start_pc&&_epc<ex_table[_ei].end_pc){jthrowable _exo=(*env)->ExceptionOccurred(env);if(_exo==NULL)break;(*env)->ExceptionClear(env);if(ex_table[_ei].catch_type_idx==0xFFFFu){sp=0;stack[sp++].l=(jobject)_exo;pc=bc+ex_table[_ei].handler_pc;vm_state=VM_STATE_OK;_exh=1;break;}else{uint16_t _ti=ex_table[_ei].catch_type_idx;if((int)_ti<ex_type_count){jclass _ec=(*env)->FindClass(env,ex_types[_ti]);if(_ec==NULL||(*env)->ExceptionCheck(env)){(*env)->ExceptionClear(env);continue;}if((*env)->IsInstanceOf(env,_exo,_ec)){sp=0;stack[sp++].l=(jobject)_exo;pc=bc+ex_table[_ei].handler_pc;vm_state=VM_STATE_OK;_exh=1;(*env)->DeleteLocalRef(env,_ec);break;}(*env)->DeleteLocalRef(env,_ec);}if(!_exh){(*env)->Throw(env,_exo);}}(*env)->DeleteLocalRef(env,_exo);}} if(!_exh) return vm_state; } }";
            case 129:
                return "{ uint16_t fid=" + prefix + "_u16(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp>=stack_cap) return VM_STATE_EXCEPTION; vmp_static_field_ref *_fr=&static_fields[fid]; switch(_fr->desc[0]){case 'Z': stack[sp++].i=(jint)(*env)->GetStaticBooleanField(env,_fr->cls,_fr->fid); break; case 'B': stack[sp++].i=(jint)(*env)->GetStaticByteField(env,_fr->cls,_fr->fid); break; case 'C': stack[sp++].i=(jint)(*env)->GetStaticCharField(env,_fr->cls,_fr->fid); break; case 'S': stack[sp++].i=(jint)(*env)->GetStaticShortField(env,_fr->cls,_fr->fid); break; default: stack[sp++].i=(*env)->GetStaticIntField(env,_fr->cls,_fr->fid); break;} if ((*env)->ExceptionCheck(env)) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } }";
            case 130:
                return "{ uint16_t fid=" + prefix + "_u16(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp<1) return VM_STATE_EXCEPTION; vmp_static_field_ref *_fr=&static_fields[fid]; jint _v=stack[--sp].i; switch(_fr->desc[0]){case 'Z': (*env)->SetStaticBooleanField(env,_fr->cls,_fr->fid,(_v != 0 ? JNI_TRUE : JNI_FALSE)); break; case 'B': (*env)->SetStaticByteField(env,_fr->cls,_fr->fid,(jbyte)_v); break; case 'C': (*env)->SetStaticCharField(env,_fr->cls,_fr->fid,(jchar)_v); break; case 'S': (*env)->SetStaticShortField(env,_fr->cls,_fr->fid,(jshort)_v); break; default: (*env)->SetStaticIntField(env,_fr->cls,_fr->fid,_v); break;} if ((*env)->ExceptionCheck(env)) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } }";
            case 131:
                return "{ uint16_t fid=" + prefix + "_u16(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp>=stack_cap) return VM_STATE_EXCEPTION; stack[sp++].j = (*env)->GetStaticLongField(env, static_fields[fid].cls, static_fields[fid].fid); if ((*env)->ExceptionCheck(env)) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } }";
            case 132:
                return "{ uint16_t fid=" + prefix + "_u16(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp<1) return VM_STATE_EXCEPTION; (*env)->SetStaticLongField(env, static_fields[fid].cls, static_fields[fid].fid, stack[--sp].j); if ((*env)->ExceptionCheck(env)) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } }";
            case 133:
                return "{ uint16_t fid=" + prefix + "_u16(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp>=stack_cap) return VM_STATE_EXCEPTION; stack[sp++].f = (*env)->GetStaticFloatField(env, static_fields[fid].cls, static_fields[fid].fid); if ((*env)->ExceptionCheck(env)) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } }";
            case 134:
                return "{ uint16_t fid=" + prefix + "_u16(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp<1) return VM_STATE_EXCEPTION; (*env)->SetStaticFloatField(env, static_fields[fid].cls, static_fields[fid].fid, stack[--sp].f); if ((*env)->ExceptionCheck(env)) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } }";
            case 135:
                return "{ uint16_t fid=" + prefix + "_u16(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp>=stack_cap) return VM_STATE_EXCEPTION; stack[sp++].d = (*env)->GetStaticDoubleField(env, static_fields[fid].cls, static_fields[fid].fid); if ((*env)->ExceptionCheck(env)) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } }";
            case 136:
                return "{ uint16_t fid=" + prefix + "_u16(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp<1) return VM_STATE_EXCEPTION; (*env)->SetStaticDoubleField(env, static_fields[fid].cls, static_fields[fid].fid, stack[--sp].d); if ((*env)->ExceptionCheck(env)) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } }";
            case 137:
                return "{ uint16_t fid=" + prefix + "_u16(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp>=stack_cap) return VM_STATE_EXCEPTION; stack[sp++].l = (*env)->GetStaticObjectField(env, static_fields[fid].cls, static_fields[fid].fid); if ((*env)->ExceptionCheck(env)) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } }";
            case 138:
                return "{ uint16_t fid=" + prefix + "_u16(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp<1) return VM_STATE_EXCEPTION; aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); if ((*env)->ExceptionCheck(env)) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } (*env)->SetStaticObjectField(env, static_fields[fid].cls, static_fields[fid].fid, stack[--sp].l); if ((*env)->ExceptionCheck(env)) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } }";
            case 139:
                return "if (sp < 3) return VM_STATE_EXCEPTION; { StackValue v; memset(&v,0,sizeof(v)); v.i=stack[--sp].i; jint idx=stack[--sp].i; jbyteArray arr=(jbyteArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, \"array null\"); { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } uint8_t tag=aide_is_boolean_array(env,(jarray)arr)?'Z':'B'; if (aide_vm_shadow_store(env, shadow_arrays, 16, (jarray)arr, tag, idx, v) != VM_STATE_OK) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } }";
            case 140:
                return "if (sp < 3) return VM_STATE_EXCEPTION; { StackValue v; memset(&v,0,sizeof(v)); v.i=stack[--sp].i; jint idx=stack[--sp].i; jcharArray arr=(jcharArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, \"array null\"); { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } if (aide_vm_shadow_store(env, shadow_arrays, 16, (jarray)arr, 'C', idx, v) != VM_STATE_OK) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } }";
            case 141:
                return "if (sp < 3) return VM_STATE_EXCEPTION; { StackValue v; memset(&v,0,sizeof(v)); v.i=stack[--sp].i; jint idx=stack[--sp].i; jshortArray arr=(jshortArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, \"array null\"); { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } if (aide_vm_shadow_store(env, shadow_arrays, 16, (jarray)arr, 'S', idx, v) != VM_STATE_OK) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } }";
            case 142:
                return "if (sp < 1) return VM_STATE_EXCEPTION; { jarray arr=(jarray)stack[sp-1].l; if (arr==NULL) { throw_npe(env, \"array null\"); { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } jint len=0; if (aide_vm_shadow_length(env, shadow_arrays, 16, arr, &len) != VM_STATE_OK) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } stack[sp-1].i=len; }";
            case 143:
                return "if (sp < 1) return VM_STATE_EXCEPTION; { uint8_t atype=" + prefix + "_u8(bc, pc, 0u, 1u); pc++; jint n=stack[--sp].i; if (sp>=stack_cap) return VM_STATE_EXCEPTION; jobject arr=NULL; switch(atype){case 4: arr=(jobject)(*env)->NewBooleanArray(env,n); break; case 5: arr=(jobject)(*env)->NewCharArray(env,n); break; case 6: arr=(jobject)(*env)->NewFloatArray(env,n); break; case 7: arr=(jobject)(*env)->NewDoubleArray(env,n); break; case 8: arr=(jobject)(*env)->NewByteArray(env,n); break; case 9: arr=(jobject)(*env)->NewShortArray(env,n); break; case 10: arr=(jobject)(*env)->NewIntArray(env,n); break; case 11: arr=(jobject)(*env)->NewLongArray(env,n); break; default: return VM_STATE_EXCEPTION;} if ((*env)->ExceptionCheck(env)) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } stack[sp++].l=arr; }";
            case 144:
                return "return VM_STATE_OK;";
            case 145:
                return "if (sp < 1) return VM_STATE_EXCEPTION; out_ret->i = stack[--sp].i; return VM_STATE_OK;";
            case 146:
                return "if (sp < 1) return VM_STATE_EXCEPTION; out_ret->j = stack[--sp].j; return VM_STATE_OK;";
            case 147:
                return "if (sp < 1) return VM_STATE_EXCEPTION; out_ret->f = stack[--sp].f; return VM_STATE_OK;";
            case 148:
                return "if (sp < 1) return VM_STATE_EXCEPTION; out_ret->d = stack[--sp].d; return VM_STATE_OK;";
            case 149:
                return "if (sp < 1) return VM_STATE_EXCEPTION; out_ret->l = stack[--sp].l; return VM_STATE_OK;";
            case 150:
                return "if (sp < 1) return VM_STATE_EXCEPTION; { jobject _exo=stack[--sp].l; if (_exo==NULL) { throw_npe(env, \"athrow null\"); _exo=(jobject)(*env)->ExceptionOccurred(env); if(_exo==NULL) return VM_STATE_EXCEPTION; (*env)->ExceptionClear(env); } uint32_t _epc=(uint32_t)(pc-1-bc); int _exh=0; for(int _ei=0;_ei<ex_table_count;_ei++){if(_epc>=ex_table[_ei].start_pc&&_epc<ex_table[_ei].end_pc){if(ex_table[_ei].catch_type_idx==0xFFFFu){sp=0;stack[sp++].l=_exo;pc=bc+ex_table[_ei].handler_pc;_exh=1;break;}else{uint16_t _ti=ex_table[_ei].catch_type_idx;if((int)_ti<ex_type_count){jclass _ec=(*env)->FindClass(env,ex_types[_ti]);if(_ec==NULL||(*env)->ExceptionCheck(env)){(*env)->ExceptionClear(env);continue;}if((*env)->IsInstanceOf(env,_exo,_ec)){sp=0;stack[sp++].l=_exo;pc=bc+ex_table[_ei].handler_pc;_exh=1;(*env)->DeleteLocalRef(env,_ec);break;}(*env)->DeleteLocalRef(env,_ec);}}}} if(!_exh){(*env)->Throw(env,(jthrowable)_exo);return VM_STATE_EXCEPTION;} }";
            case 151:
                return "/* exception region marker */";
            case 152:
                return "if (sp < 1) return VM_STATE_EXCEPTION; { jobject o=stack[--sp].l; if (o==NULL) { throw_npe(env, \"monitorenter null\"); { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } if ((*env)->MonitorEnter(env,o)!=JNI_OK || (*env)->ExceptionCheck(env)) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } }";
            case 153:
                return "if (sp < 1) return VM_STATE_EXCEPTION; { jobject o=stack[--sp].l; if (o==NULL) { throw_npe(env, \"monitorexit null\"); { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } if ((*env)->MonitorExit(env,o)!=JNI_OK || (*env)->ExceptionCheck(env)) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } }";
            case 154:
                return "{ uint32_t _site=(uint32_t)(op_pc-bc); uint8_t _tl=" + prefix + "_u8(bc,pc,0u,1u); pc++; uint8_t _tk=" + prefix + "_u8(bc,pc,0u,1u); pc++; if(_tl==0||_tl>240) return VM_STATE_EXCEPTION; char _tn[256]; for(uint8_t _ti=0;_ti<_tl;_ti++){uint8_t _eb=" + prefix + "_u8(bc,pc,0u,1u); pc++; uint8_t _mk=aide_vm_lit_mask(_tk,(uint32_t)_ti,(uint32_t)method_variant_id,_site,(uint32_t)_tl,VM_OP_NEW); _tn[_ti]=(char)aide_vm_lit_xor8(_eb,_mk,_site^((uint32_t)_tl<<8)^(uint32_t)_ti);} _tn[_tl]=0; jclass _tc=(*env)->FindClass(env,_tn); if(_tc==NULL||(*env)->ExceptionCheck(env)) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } if(sp>=stack_cap){(*env)->DeleteLocalRef(env,_tc);return VM_STATE_EXCEPTION;} jobject _o=(*env)->AllocObject(env,_tc); (*env)->DeleteLocalRef(env,_tc); if((*env)->ExceptionCheck(env)) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } stack[sp++].l=_o; }";
            case 155:
                return "if(sp<1) return VM_STATE_EXCEPTION; { uint32_t _site=(uint32_t)(op_pc-bc); uint8_t _tl=" + prefix + "_u8(bc,pc,0u,1u); pc++; uint8_t _tk=" + prefix + "_u8(bc,pc,0u,1u); pc++; if(_tl==0||_tl>240) return VM_STATE_EXCEPTION; char _tn[256]; for(uint8_t _ti=0;_ti<_tl;_ti++){uint8_t _eb=" + prefix + "_u8(bc,pc,0u,1u); pc++; uint8_t _mk=aide_vm_lit_mask(_tk,(uint32_t)_ti,(uint32_t)method_variant_id,_site,(uint32_t)_tl,VM_OP_ANEWARRAY); _tn[_ti]=(char)aide_vm_lit_xor8(_eb,_mk,_site^((uint32_t)_tl<<8)^(uint32_t)_ti);} _tn[_tl]=0; jclass _tc=(*env)->FindClass(env,_tn); if(_tc==NULL||(*env)->ExceptionCheck(env)) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } jint _n=stack[--sp].i; if(sp>=stack_cap){(*env)->DeleteLocalRef(env,_tc);return VM_STATE_EXCEPTION;} jobjectArray _a=(*env)->NewObjectArray(env,_n,_tc,NULL); (*env)->DeleteLocalRef(env,_tc); if((*env)->ExceptionCheck(env)) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } stack[sp++].l=(jobject)_a; }";
            case 156:
                return "if(sp<1) return VM_STATE_EXCEPTION; { uint32_t _site=(uint32_t)(op_pc-bc); uint8_t _tl=" + prefix + "_u8(bc,pc,0u,1u); pc++; uint8_t _tk=" + prefix + "_u8(bc,pc,0u,1u); pc++; if(_tl==0||_tl>240) return VM_STATE_EXCEPTION; char _tn[256]; for(uint8_t _ti=0;_ti<_tl;_ti++){uint8_t _eb=" + prefix + "_u8(bc,pc,0u,1u); pc++; uint8_t _mk=aide_vm_lit_mask(_tk,(uint32_t)_ti,(uint32_t)method_variant_id,_site,(uint32_t)_tl,VM_OP_CHECKCAST); _tn[_ti]=(char)aide_vm_lit_xor8(_eb,_mk,_site^((uint32_t)_tl<<8)^(uint32_t)_ti);} _tn[_tl]=0; jclass _tc=(*env)->FindClass(env,_tn); if(_tc==NULL||(*env)->ExceptionCheck(env)) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } jobject _o=stack[sp-1].l; if(_o!=NULL && !(*env)->IsInstanceOf(env,_o,_tc)){(*env)->DeleteLocalRef(env,_tc); jclass _cc=(*env)->FindClass(env,\"java/lang/ClassCastException\"); if(_cc!=NULL)(*env)->ThrowNew(env,_cc,_tn); if(_cc!=NULL)(*env)->DeleteLocalRef(env,_cc); { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } (*env)->DeleteLocalRef(env,_tc); if((*env)->ExceptionCheck(env)) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } }";
            case 157:
                return "if(sp<1) return VM_STATE_EXCEPTION; { uint32_t _site=(uint32_t)(op_pc-bc); uint8_t _tl=" + prefix + "_u8(bc,pc,0u,1u); pc++; uint8_t _tk=" + prefix + "_u8(bc,pc,0u,1u); pc++; if(_tl==0||_tl>240) return VM_STATE_EXCEPTION; char _tn[256]; for(uint8_t _ti=0;_ti<_tl;_ti++){uint8_t _eb=" + prefix + "_u8(bc,pc,0u,1u); pc++; uint8_t _mk=aide_vm_lit_mask(_tk,(uint32_t)_ti,(uint32_t)method_variant_id,_site,(uint32_t)_tl,VM_OP_INSTANCEOF); _tn[_ti]=(char)aide_vm_lit_xor8(_eb,_mk,_site^((uint32_t)_tl<<8)^(uint32_t)_ti);} _tn[_tl]=0; jclass _tc=(*env)->FindClass(env,_tn); if(_tc==NULL||(*env)->ExceptionCheck(env)) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } jobject _o=stack[sp-1].l; stack[sp-1].i=(_o!=NULL && (*env)->IsInstanceOf(env,_o,_tc))?1:0; (*env)->DeleteLocalRef(env,_tc); if((*env)->ExceptionCheck(env)) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } }";
            case 158:
                return "{ uint16_t fid=" + prefix + "_u16(bc,pc); pc+=2; if((int)fid>=instance_field_count) return VM_STATE_EXCEPTION; vmp_static_field_ref *_fr=&instance_fields[fid]; char _t=_fr->desc[0]; if(sp<1) return VM_STATE_EXCEPTION; jobject _o=stack[--sp].l; if(_o==NULL) { throw_npe(env, \"field null\"); { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } if(sp>=stack_cap) return VM_STATE_EXCEPTION; switch(_t){case 'Z': stack[sp++].i=(*env)->GetBooleanField(env,_o,_fr->fid); break; case 'B': stack[sp++].i=(*env)->GetByteField(env,_o,_fr->fid); break; case 'C': stack[sp++].i=(*env)->GetCharField(env,_o,_fr->fid); break; case 'S': stack[sp++].i=(*env)->GetShortField(env,_o,_fr->fid); break; case 'I': stack[sp++].i=(*env)->GetIntField(env,_o,_fr->fid); break; case 'J': stack[sp++].j=(*env)->GetLongField(env,_o,_fr->fid); break; case 'F': stack[sp++].f=(*env)->GetFloatField(env,_o,_fr->fid); break; case 'D': stack[sp++].d=(*env)->GetDoubleField(env,_o,_fr->fid); break; case 'L': case '[': stack[sp++].l=(*env)->GetObjectField(env,_o,_fr->fid); break; default: return VM_STATE_EXCEPTION;} if((*env)->ExceptionCheck(env)) return VM_STATE_EXCEPTION; }";
            case 159:
                return "{ uint16_t fid=" + prefix + "_u16(bc,pc); pc+=2; if((int)fid>=instance_field_count) return VM_STATE_EXCEPTION; vmp_static_field_ref *_fr=&instance_fields[fid]; char _t=_fr->desc[0]; if(sp<2) return VM_STATE_EXCEPTION; StackValue _v=stack[--sp]; jobject _o=stack[--sp].l; if(_o==NULL) { throw_npe(env, \"field null\"); { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } if(_t=='L'||_t=='['){ aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); if((*env)->ExceptionCheck(env)) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } } switch(_t){case 'Z': (*env)->SetBooleanField(env,_o,_fr->fid,(_v.i != 0 ? JNI_TRUE : JNI_FALSE)); break; case 'B': (*env)->SetByteField(env,_o,_fr->fid,(jbyte)_v.i); break; case 'C': (*env)->SetCharField(env,_o,_fr->fid,(jchar)_v.i); break; case 'S': (*env)->SetShortField(env,_o,_fr->fid,(jshort)_v.i); break; case 'I': (*env)->SetIntField(env,_o,_fr->fid,_v.i); break; case 'J': (*env)->SetLongField(env,_o,_fr->fid,_v.j); break; case 'F': (*env)->SetFloatField(env,_o,_fr->fid,_v.f); break; case 'D': (*env)->SetDoubleField(env,_o,_fr->fid,_v.d); break; case 'L': case '[': (*env)->SetObjectField(env,_o,_fr->fid,_v.l); break; default: return VM_STATE_EXCEPTION;} if((*env)->ExceptionCheck(env)) return VM_STATE_EXCEPTION; }";
            case 160:
                return "{ const uint8_t *call_pc=pc-1; uint16_t mid=" + prefix + "_u16(bc,pc); pc+=2; aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); if((*env)->ExceptionCheck(env)) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } if(vm_call_method(env,thiz,method_refs,method_ref_count,mid,stack,&sp,stack_cap)!=VM_STATE_OK) { int ex_handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(call_pc-bc),stack,&sp,&pc); if(ex_handled>0) { } else return VM_STATE_EXCEPTION; } }";
            case 161:
                return "{ const uint8_t *call_pc=pc-1; uint16_t mid=" + prefix + "_u16(bc,pc); pc+=2; aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); if((*env)->ExceptionCheck(env)) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } if(vm_call_method(env,thiz,method_refs,method_ref_count,mid,stack,&sp,stack_cap)!=VM_STATE_OK) { int ex_handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(call_pc-bc),stack,&sp,&pc); if(ex_handled>0) { } else return VM_STATE_EXCEPTION; } }";
            case 162:
                return "{ const uint8_t *call_pc=pc-1; uint16_t mid=" + prefix + "_u16(bc,pc); pc+=2; aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); if((*env)->ExceptionCheck(env)) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } if(vm_call_method(env,thiz,method_refs,method_ref_count,mid,stack,&sp,stack_cap)!=VM_STATE_OK) { int ex_handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(call_pc-bc),stack,&sp,&pc); if(ex_handled>0) { } else return VM_STATE_EXCEPTION; } }";
            case 163:
                return "{ const uint8_t *call_pc=pc-1; uint16_t mid=" + prefix + "_u16(bc,pc); pc+=2; aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); if((*env)->ExceptionCheck(env)) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } if(vm_call_method(env,thiz,method_refs,method_ref_count,mid,stack,&sp,stack_cap)!=VM_STATE_OK) { int ex_handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(call_pc-bc),stack,&sp,&pc); if(ex_handled>0) { } else return VM_STATE_EXCEPTION; } }";
            case 164:
                return "{ uint32_t _site=(uint32_t)(op_pc-bc); uint8_t _sl=" + prefix + "_u8(bc,pc,0u,1u); pc++; uint8_t _sk=" + prefix + "_u8(bc,pc,0u,1u); pc++; if(_sl>240||sp>=stack_cap) return VM_STATE_EXCEPTION; char _sv[241]; for(uint8_t _si=0;_si<_sl;_si++){uint8_t _eb=" + prefix + "_u8(bc,pc,0u,1u); pc++; uint8_t _mk=aide_vm_lit_mask(_sk,(uint32_t)_si,(uint32_t)method_variant_id,_site,(uint32_t)_sl,VM_OP_LDC_STRING); _sv[_si]=(char)aide_vm_lit_xor8(_eb,_mk,_site^((uint32_t)_sl<<8)^(uint32_t)_si);} _sv[_sl]=0; jstring _js=(*env)->NewStringUTF(env,_sv); memset(_sv,0,sizeof(_sv)); if(_js==NULL||(*env)->ExceptionCheck(env)) return VM_STATE_EXCEPTION; stack[sp++].l=(jobject)_js; }";
            case 165:
                return "{ uint32_t _site=(uint32_t)(op_pc-bc); uint8_t _tl=" + prefix + "_u8(bc,pc,0u,1u); pc++; uint8_t _tk=" + prefix + "_u8(bc,pc,0u,1u); pc++; if(_tl==0||_tl>240||sp>=stack_cap) return VM_STATE_EXCEPTION; char _tn[256]; for(uint8_t _ti=0;_ti<_tl;_ti++){uint8_t _eb=" + prefix + "_u8(bc,pc,0u,1u); pc++; uint8_t _mk=aide_vm_lit_mask(_tk,(uint32_t)_ti,(uint32_t)method_variant_id,_site,(uint32_t)_tl,VM_OP_LDC_CLASS); _tn[_ti]=(char)aide_vm_lit_xor8(_eb,_mk,_site^((uint32_t)_tl<<8)^(uint32_t)_ti);} _tn[_tl]=0; jclass _tc=vm_resolve_class_literal(env,_tn); if(_tc==NULL||(*env)->ExceptionCheck(env)) { { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } stack[sp++].l=_tc; }";
            case 166:
                return "{ uint32_t _site=(uint32_t)(op_pc-bc); uint8_t _tl=" + prefix + "_u8(bc,pc,0u,1u); pc++; uint8_t _tk=" + prefix + "_u8(bc,pc,0u,1u); pc++; if(_tl==0||_tl>240) return VM_STATE_EXCEPTION; char _tn[256]; for(uint8_t _ti=0;_ti<_tl;_ti++){uint8_t _eb=" + prefix + "_u8(bc,pc,0u,1u); pc++; uint8_t _mk=aide_vm_lit_mask(_tk,(uint32_t)_ti,(uint32_t)method_variant_id,_site,(uint32_t)_tl,VM_OP_MULTIANEWARRAY); _tn[_ti]=(char)aide_vm_lit_xor8(_eb,_mk,_site^((uint32_t)_tl<<8)^(uint32_t)_ti);} _tn[_tl]=0; uint8_t _dims=" + prefix + "_u8(bc,pc,0u,1u); pc++; if(_dims==0||_dims>16||sp<(int)_dims||sp>=stack_cap) return VM_STATE_EXCEPTION; jint _ds[16]; for(int _di=(int)_dims-1;_di>=0;_di--){_ds[_di]=stack[--sp].i;} jobject _arr=vm_new_multi_array(env,_tn,_ds,0,(int)_dims); if(_arr==NULL||(*env)->ExceptionCheck(env)) { memset(_ds,0,sizeof(_ds)); { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } stack[sp++].l=_arr; memset(_ds,0,sizeof(_ds)); }";
            case 176:
                return "if (sp < 1) return VM_STATE_EXCEPTION; cm_i32_a = stack[--sp].i; cm_i64_a = (jlong)cm_i32_a; vf=" + prefix + "_vf_i32(cm_i32_a, vf);";
            case 177:
                return "if (sp < 1) return VM_STATE_EXCEPTION; cm_i32_b = stack[--sp].i; cm_i64_b = (jlong)cm_i32_b; vf=" + prefix + "_vf_i32(cm_i32_b, vf);";
            case 178:
                return "if (sp >= stack_cap) return VM_STATE_EXCEPTION; stack[sp++].i = cm_i32_a; vf=" + prefix + "_vf_i32(cm_i32_a, vf);";
            case 179:
                return "cm_i32_a = (jint)~((uint32_t)cm_i32_a); vf=" + prefix + "_vf_i32(cm_i32_a, vf);";
            case 180:
                return "cm_i32_b = (jint)~((uint32_t)cm_i32_b); vf=" + prefix + "_vf_i32(cm_i32_b, vf);";
            case 181:
                return "cm_i32_a = (jint)((uint32_t)cm_i32_a + 1u); vf=" + prefix + "_vf_i32(cm_i32_a, vf);";
            case 182:
                return "cm_i32_b = (jint)((uint32_t)cm_i32_b + 1u); vf=" + prefix + "_vf_i32(cm_i32_b, vf);";
            case 183:
                return "{ jint _old=cm_i32_a; cm_i32_a = (jint)((uint32_t)cm_i32_a + (uint32_t)cm_i32_b); vf=" + prefix + "_vf_add_i32(_old, cm_i32_b, vf); }";
            case 184:
                return "cm_i32_a = (jint)~((uint32_t)cm_i32_a & (uint32_t)cm_i32_b); vf=" + prefix + "_vf_i32(cm_i32_a, vf);";
            case 185:
                return "cm_i32_a = (jint)~((uint32_t)cm_i32_a | (uint32_t)cm_i32_b); vf=" + prefix + "_vf_i32(cm_i32_a, vf);";
            case 186:
                return "cm_i32_t = (jint)~((uint32_t)cm_i32_a & (uint32_t)cm_i32_b); vf^=(uint32_t)cm_i32_t;";
            case 187:
                return "cm_i32_a = (jint)~((uint32_t)cm_i32_a & (uint32_t)cm_i32_t); vf=" + prefix + "_vf_i32(cm_i32_a, vf);";
            case 188:
                return "cm_i32_b = (jint)~((uint32_t)cm_i32_b & (uint32_t)cm_i32_t); vf=" + prefix + "_vf_i32(cm_i32_b, vf);";
            case 189:
                return "cm_i32_a = (jint)((uint32_t)cm_i32_a * (uint32_t)cm_i32_b); vf=" + prefix + "_vf_i32(cm_i32_a, vf);";
            case 190:
                return "if (cm_i32_b == 0) { vm_throw_arith(env, \"/ by zero\"); { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } else { cm_i32_a = (cm_i32_a == (jint)0x80000000 && cm_i32_b == -1) ? cm_i32_a : (cm_i32_a / cm_i32_b); vf=" + prefix + "_vf_i32(cm_i32_a, vf); }";
            case 191:
                return "if (cm_i32_b == 0) { vm_throw_arith(env, \"/ by zero\"); { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } else { cm_i32_a = (cm_i32_a == (jint)0x80000000 && cm_i32_b == -1) ? 0 : (cm_i32_a % cm_i32_b); vf=" + prefix + "_vf_i32(cm_i32_a, vf); }";
            case 192:
                return "cm_i32_a = (jint)(cm_i32_a << (cm_i32_b & 0x1F)); vf=" + prefix + "_vf_i32(cm_i32_a, vf);";
            case 193:
                return "cm_i32_a = (jint)(cm_i32_a >> (cm_i32_b & 0x1F)); vf=" + prefix + "_vf_i32(cm_i32_a, vf);";
            case 194:
                return "cm_i32_a = (jint)((uint32_t)cm_i32_a >> (cm_i32_b & 0x1F)); vf=" + prefix + "_vf_i32(cm_i32_a, vf);";
            case 195:
                return "if (sp < 1) return VM_STATE_EXCEPTION; cm_i64_a = stack[--sp].j; cm_i32_a = (jint)cm_i64_a; vf=" + prefix + "_vf_i32((jint)(((uint64_t)cm_i64_a) ^ (((uint64_t)cm_i64_a) >> 32)), vf);";
            case 196:
                return "if (sp < 1) return VM_STATE_EXCEPTION; cm_i64_b = stack[--sp].j; cm_i32_b = (jint)cm_i64_b; vf=" + prefix + "_vf_i32((jint)(((uint64_t)cm_i64_b) ^ (((uint64_t)cm_i64_b) >> 32)), vf);";
            case 197:
                return "if (sp >= stack_cap) return VM_STATE_EXCEPTION; stack[sp++].j = cm_i64_a; vf=" + prefix + "_vf_i32((jint)(((uint64_t)cm_i64_a) ^ (((uint64_t)cm_i64_a) >> 32)), vf);";
            case 198:
                return "cm_i64_a = (jlong)~((uint64_t)cm_i64_a); vf=" + prefix + "_vf_i32((jint)(((uint64_t)cm_i64_a) ^ (((uint64_t)cm_i64_a) >> 32)), vf);";
            case 199:
                return "cm_i64_b = (jlong)~((uint64_t)cm_i64_b); vf=" + prefix + "_vf_i32((jint)(((uint64_t)cm_i64_b) ^ (((uint64_t)cm_i64_b) >> 32)), vf);";
            case 200:
                return "cm_i64_a = (jlong)((uint64_t)cm_i64_a + 1ULL); vf=" + prefix + "_vf_i32((jint)(((uint64_t)cm_i64_a) ^ (((uint64_t)cm_i64_a) >> 32)), vf);";
            case 201:
                return "cm_i64_b = (jlong)((uint64_t)cm_i64_b + 1ULL); vf=" + prefix + "_vf_i32((jint)(((uint64_t)cm_i64_b) ^ (((uint64_t)cm_i64_b) >> 32)), vf);";
            case 202:
                return "cm_i64_a = (jlong)((uint64_t)cm_i64_a + (uint64_t)cm_i64_b); vf=" + prefix + "_vf_i32((jint)(((uint64_t)cm_i64_a) ^ (((uint64_t)cm_i64_a) >> 32)), vf);";
            case 203:
                return "cm_i64_a = (jlong)~((uint64_t)cm_i64_a & (uint64_t)cm_i64_b); vf=" + prefix + "_vf_i32((jint)(((uint64_t)cm_i64_a) ^ (((uint64_t)cm_i64_a) >> 32)), vf);";
            case 204:
                return "cm_i64_a = (jlong)~((uint64_t)cm_i64_a | (uint64_t)cm_i64_b); vf=" + prefix + "_vf_i32((jint)(((uint64_t)cm_i64_a) ^ (((uint64_t)cm_i64_a) >> 32)), vf);";
            case 205:
                return "cm_i64_t = (jlong)~((uint64_t)cm_i64_a & (uint64_t)cm_i64_b); vf^=(uint32_t)((uint64_t)cm_i64_t ^ ((uint64_t)cm_i64_t >> 32));";
            case 206:
                return "cm_i64_a = (jlong)~((uint64_t)cm_i64_a & (uint64_t)cm_i64_t); vf=" + prefix + "_vf_i32((jint)(((uint64_t)cm_i64_a) ^ (((uint64_t)cm_i64_a) >> 32)), vf);";
            case 207:
                return "cm_i64_b = (jlong)~((uint64_t)cm_i64_b & (uint64_t)cm_i64_t); vf=" + prefix + "_vf_i32((jint)(((uint64_t)cm_i64_b) ^ (((uint64_t)cm_i64_b) >> 32)), vf);";
            case 208:
                return "cm_i64_a = (jlong)((uint64_t)cm_i64_a * (uint64_t)cm_i64_b); vf=" + prefix + "_vf_i32((jint)(((uint64_t)cm_i64_a) ^ (((uint64_t)cm_i64_a) >> 32)), vf);";
            case 209:
                return "if (cm_i64_b == 0) { vm_throw_arith(env, \"/ by zero\"); { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } else { cm_i64_a = (cm_i64_a == (jlong)0x8000000000000000ULL && cm_i64_b == -1) ? cm_i64_a : (cm_i64_a / cm_i64_b); vf=" + prefix + "_vf_i32((jint)(((uint64_t)cm_i64_a) ^ (((uint64_t)cm_i64_a) >> 32)), vf); }";
            case 210:
                return "if (cm_i64_b == 0) { vm_throw_arith(env, \"/ by zero\"); { aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int _handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(op_pc-bc),stack,&sp,&pc); if(_handled<=0) return VM_STATE_EXCEPTION; goto " + dispBase + "_dispatch" + "; } } else { cm_i64_a = (cm_i64_a == (jlong)0x8000000000000000ULL && cm_i64_b == -1) ? 0 : (cm_i64_a % cm_i64_b); vf=" + prefix + "_vf_i32((jint)(((uint64_t)cm_i64_a) ^ (((uint64_t)cm_i64_a) >> 32)), vf); }";
            case 211:
                return "cm_i64_a = (jlong)(cm_i64_a << (cm_i32_b & 0x3F)); vf=" + prefix + "_vf_i32((jint)(((uint64_t)cm_i64_a) ^ (((uint64_t)cm_i64_a) >> 32)), vf);";
            case 212:
                return "cm_i64_a = (jlong)(cm_i64_a >> (cm_i32_b & 0x3F)); vf=" + prefix + "_vf_i32((jint)(((uint64_t)cm_i64_a) ^ (((uint64_t)cm_i64_a) >> 32)), vf);";
            case 213:
                return "cm_i64_a = (jlong)((uint64_t)cm_i64_a >> (cm_i32_b & 0x3F)); vf=" + prefix + "_vf_i32((jint)(((uint64_t)cm_i64_a) ^ (((uint64_t)cm_i64_a) >> 32)), vf);";
            default:
                throw new IllegalStateException("unknown canonical opcode 0x" + Integer.toHexString(canonical));
        }
    }

    private static List<VmDispatcherSourceEmitter.VmHandlerTemplate> buildHandlerTemplatesWithMask(OpcodePermutationTable text100, boolean flag, String text, boolean[] flags) {
        int idx = text.lastIndexOf("_op");
        String dispBase = (idx > 0) ? text.substring(0, idx) : text;
        long seed = text100.getPrimarySeed();
        long seedAlt = text100.getSecondarySeed();
        long s = seed ^ seedAlt;
        boolean[] used = new boolean[256];
        java.util.ArrayList<VmDispatcherSourceEmitter.VmHandlerTemplate> list = new java.util.ArrayList<>();
        String rel = flag ? "if (aide_vmp_bc_release != NULL) aide_vmp_bc_release(); " : "";
        for (int canonical : text100.getCanonicalOpcodes()) {
            if (flags != null && (canonical < 0 || canonical >= flags.length || !flags[canonical])) {
                continue;
            }
            String body = renderVmCanonicalBody(canonical, seed, text, dispBase);
            body = body
                    .replace("return VM_STATE_OK;", "{ aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); " + rel + "return VM_STATE_OK; }")
                    .replace("return VM_STATE_EXCEPTION;", "{ aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); " + rel + "return VM_STATE_EXCEPTION; }")
                    .replace("return vm_state;", "{ aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); " + rel + "return vm_state; }");
            int[] wires = text100.getEncodedAliases(canonical);
            long kc = finalizeSplitMixWord(s ^ ((long) wires[0] << 32) ^ (long) canonical ^ 0x4F1BBCDCBFA54009L);
            int r2 = 5 + (int) (kc & 7L);
            long m1 = (kc >>> 32) & 0xFFFFF000L;
            body = String.format(
                    "aide_key_chain ^= 0x%016XULL + ((uint64_t)(uint32_t)sp << 11) + (uint64_t)(uint32_t)(pc - bc); "
                            + "aide_key_chain = (aide_key_chain << %d) | (aide_key_chain >> %d); "
                            + "if (((uint32_t)(aide_key_chain ^ aide_vm_noise ^ aide_stack_key) & 0xFFFFF000u) == 0x%08Xu) { aide_path_hash ^= aide_key_chain; } %s",
                    kc, r2, 64 - r2, m1, body);
            for (int wire : wires) {
                used[wire & 255] = true;
                long order = finalizeSplitMixWord(seed ^ ((long) wire << 32) ^ (long) canonical);
                long fragSeed = finalizeSplitMixWord(s ^ ((long) wire << 32) ^ ((long) canonical << 7) ^ -4536780281564398995L);
                List<String> frags = wrapPathHashFragments(List.of(body), fragSeed);
                list.add(new VmDispatcherSourceEmitter.VmHandlerTemplate(wire, order, frags, true));
            }
        }
        int maxDecoys = 24 + (int) (finalizeSplitMixWord(s ^ -6502254344286311165L) & 15L);
        long rng = finalizeSplitMixWord(s ^ -3335678366873096957L);
        int dc = 0;
        for (int att = 0; att < 256 && dc < maxDecoys; att++) {
            rng = finalizeSplitMixWord(rng + -7046029254386353131L + (long) att);
            int w = (int) (rng & 255L);
            if (used[w] || text100.decodeWireOpcode(w) != -1) {
                continue;
            }
            used[w] = true;
            int kind = (int) ((rng >>> 8) & 3L);
            String body;
            switch (kind) {
                case 0:
                    body = "aide_vm_noise ^= ((uint64_t)sp << 32) ^ (uint64_t)local_count; aide_key_chain ^= aide_vm_noise; if ((aide_vm_noise & 0x2000000000000000ULL) == 0) { aide_vm_noise++; }";
                    break;
                case 1:
                    body = "if (stack_cap > 0 && sp > stack_cap + 7) { stack[0].j ^= (jlong)aide_vm_noise; } aide_path_hash ^= aide_vm_noise + 0xD6E8FEB86659FD93ULL;";
                    break;
                case 2:
                    body = "if (local_count < 0) { locals[0].i ^= (jint)aide_vm_noise; } aide_stack_key = (aide_stack_key << 9) | (aide_stack_key >> 55);";
                    break;
                default:
                    body = "if (((aide_vm_noise ^ bc_len) & 0x7FFFu) == 0x1234u) { "
                            + (flag ? "if (aide_vmp_bc_release != NULL) aide_vmp_bc_release(); " : "")
                            + "aide_key_chain ^= aide_stack_key; return VM_STATE_EXCEPTION; }";
                    break;
            }
            long order = finalizeSplitMixWord(rng ^ ((long) w << 24));
            list.add(new VmDispatcherSourceEmitter.VmHandlerTemplate(w, order, body, (dc & 1) == 0));
            dc++;
        }
        list.sort(java.util.Comparator.comparingLong(VmDispatcherSourceEmitter.VmHandlerTemplate::order));
        return list;
    }

    public static String renderDispatcherBodyWithMask(String text100, OpcodePermutationTable opcodePermutationTable, VmDispatcherSourceEmitter.MethodDispatchMetadata methodDispatchMetadata, boolean flag, long seed, int count, boolean[] flags) {
        return emitMbaXor(text100, opcodePermutationTable, methodDispatchMetadata, flag, seed, count, flags);
    }

    private static String emitMbaOr(int count, String text, String textAlt) {
        return "~(~" + text + " | ~" + text + ")";
    }

    private static long deriveBlockKey(int text100, long seed, long seedAlt) {
        long s = finalizeSplitMixWord(seed ^ seedAlt ^ -4132994306676758123L);
        long k1 = finalizeSplitMixWord(s ^ 5871781006564002453L);
        long k2 = finalizeSplitMixWord(s ^ 7809847782465536322L) | 1L;
        long h = (((long) text100 & 255L) ^ k1) * k2;
        h ^= h >>> 33;
        h += -7046029254386353131L;
        h ^= h >>> 29;
        h *= -4658895280553007687L;
        return h ^ (h >>> 31);
    }

    static String appendPerOpSampleDefine(java.lang.String text) {
        return text + "#ifndef AIDE_VMP_PEROP_SAMPLE_MASK\\n#define AIDE_VMP_PEROP_SAMPLE_M";
    }

    static String emitMbaAdd(java.lang.String text, java.lang.String textAlt) {
        return "abc" + text;
    }

    static String emitSiteSlotProbe(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
        return "{ uint32_t _site=(uint32_t)(op_pc-bc); uint8_t _sl=" + text + "(bc,pc,0u,1u); pc++; uint8_t _sk=" + text + "(bc,pc,0u,1u); pc++; if(_sl>240||sp>=stack_cap) return VM_STATE_EXCEPTION; char _sv[241]; for(uint8_t _si=0;_si<_sl;_si++){uint8_t _eb=" + text + "(bc,pc,0u,1u); pc++; uint8_t _mk=aide_vm_lit_mask(_sk,(uint32_t)_si,(uint32_t)method_variant_id,_site,(uint32_t)_sl,VM_OP_LDC_STRING); _sv[_si]=(char)aide_vm_lit_xor8(_eb,_mk,_site^((uint32_t)_sl<<8)^(uint32_t)_si);} _sv[_sl]=0; jstring _js=(*env)->NewStringUTF(env,_sv); memset(_sv,0,sizeof(_sv)); if(_js==NULL||(*env)->ExceptionCheck(env)) return VM_STATE_EXCEPTION; stack[sp++].l=(jobject)_js; }";
    }

    static String emitSiteTagProbe(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
        return "uint32_t _site=(uint32_t)(op_pc-bc); uint8_t _tl=" + text + "(bc,pc,0u,1u); pc++; uint8_t _tk=" + text + "(bc,pc,0u,1u); pc++; if(_tl==0||_tl>240) return VM_STATE_EXCEPTION; char _tn[256]; for(uint8_t _ti=0;_ti<_tl;_ti++){uint8_t _eb=" + text + "(bc,pc,0u,1u); pc++; uint8_t _mk=aide_vm_lit_mask(_tk,(uint32_t)_ti,(uint32_t)method_variant_id,_site,(uint32_t)_tl,VM_OP_MULTIANEWARRAY); _tn[_ti]=(char)aide_vm_lit_xor8(_eb,_mk,_site^((uint32_t)_tl<<8)^(uint32_t)_ti);} _tn[_tl]=0;";
    }

    static String emitMultiArrayDims(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
        return "{ " + text + " uint8_t _dims=" + text + "(bc,pc,0u,1u); pc++; if(_dims==0||_dims>16||sp<(int)_dims||sp>=stack_cap) return VM_STATE_EXCEPTION; jint _ds[16]; for(int _di=(int)_dims-1;_di>=0;_di--){_ds[_di]=stack[--sp].i;} jobject _arr=vm_new_multi_array(env,_tn,_ds,0,(int)_dims); if(_arr==NULL||(*env)->ExceptionCheck(env)) { memset(_ds,0,sizeof(_ds)); " + text + " } stack[sp++].l=_arr; memset(_ds,0,sizeof(_ds)); }";
    }

    static String emitVmFieldAccessHandler(java.lang.String text99) {
        return "{ uint16_t fid=" + text99 + "(bc,pc); pc+=2; if((int)fid>=instance_field_count) return VM_STATE_EXCEPTION; vmp_static_field_ref *_fr=&instance_fields[fid]; char _t=_fr->desc[0]; ";
    }

    static String emitNullObjectGuard(java.lang.String text, java.lang.String textAlt) {
        return text + "if(sp<1) return VM_STATE_EXCEPTION; jobject _o=stack[--sp].l; if(_o";
    }

    static String emitTwoSlotObjectGuard(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
        return text + "if(sp<2) return VM_STATE_EXCEPTION; StackValue _v=stack[--sp]; jobj";
    }

    static java.lang.String emitMonitorEnter(java.lang.String text98) {
        return "{ aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); int";
    }

    static String emitMbaNegateSecondary(java.lang.String text) {
        return "(~" + text + " + 1u)";
    }

    static String emitMbaSubZero(java.lang.String text) {
        return "(0u - " + text + ")";
    }

    static java.lang.String emitMbaNegateHelper(java.lang.String text) {
        return "((" + text + " ^ 0xFFFFFFFFu) + 1u)";
    }

    static java.lang.String emitMbaNegate(java.lang.String text) {
        return "(~(" + text + " - 1u))";
    }

    static String emitMbaNegateExtended(java.lang.String text) {
        return "(~" + text + " + 1ull)";
    }

    static java.lang.String emitMbaSubZeroAlt(java.lang.String text) {
        return "(0ull - " + text + ")";
    }

    static java.lang.String emitXorAllOnes64PlusOne(java.lang.String text) {
        return "((" + text + " ^ 0xFFFFFFFFFFFFFFFFull) + 1ull)";
    }

    static java.lang.String emitMbaNegateAlt(java.lang.String text) {
        return "(~(" + text + " - 1ull))";
    }

    static java.lang.String emitMbaBitOrSecondary(java.lang.String text, java.lang.String textAlt) {
        return "(" + text + " | Z)";
    }

    static String emitMbaBitOr(java.lang.String text, java.lang.String textAlt) {
        return "~(~" + text + " & ~" + text + ")";
    }

    static String emitMbaBitAndAlt(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
        return "((" + text + " & ~" + text + ") ^ " + text + ")";
    }

    static String emitMbaBitOrAlt(java.lang.String text, java.lang.String textAlt) {
        return "(" + text + " | " + text + ")";
    }

    static java.lang.String emitMbaBitAnd(java.lang.String text, java.lang.String textAlt) {
        return "(" + text + " & Z)";
    }

    static java.lang.String emitMbaBitAndSecondary(java.lang.String text, java.lang.String textAlt) {
        return "~(~" + text + " | ~Z)";
    }

    static java.lang.String emitMbaBitAnd(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
        return "((" + text + " ^ ~Z) & Z)";
    }

    static java.lang.String emitMbaBitAndAlt(java.lang.String text, java.lang.String textAlt) {
        return "(" + text + " & Z)";
    }

    static java.lang.String emitMbaNegateAlt(java.lang.String text, java.lang.String textAlt) {
        return "(" + text + " + (~Z) + 1ull)";
    }

    static String emitMbaXorSecondary(java.lang.String text, java.lang.String textAlt) {
        return "(" + text + " - (" + text + " ^ 0ull))";
    }

    static String emitMbaAddAlt(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "((" + text + " ^ " + text + ") - ((~" + text + " & " + text + ") << 1))";
    }

    static String emitMbaNegate(java.lang.String text, java.lang.String textAlt) {
        return "(" + text + " + (~(" + text + " - 1ull)))";
    }

    static String emitMbaMultiplyAlt(java.lang.String text, java.lang.String textAlt) {
        return "(" + text + " * " + text + ")";
    }

    static String emitMbaAddStrict(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "((" + text + " & 0xFFFFFFFFull) * " + text + " + ((" + text + " >> 32) * " + text + " << 32))";
    }

    static String emitSelfProduct(java.lang.String text, java.lang.String textAlt) {
        return "(" + text + " * " + text + ")";
    }

    static String emitMbaAdd(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "((" + text + " * (" + text + " ^ 0ull)) + ((" + text + " & " + text + ") & 0ull))";
    }

    static String emitMbaMultiplySecondary(java.lang.String text, java.lang.String textAlt) {
        return "(" + text + " * " + text + ")";
    }

    static String emitSplitMultiply(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "((" + text + " & 0xFFFFu) * " + text + " + ((" + text + " >> 16) * " + text + " << 16))";
    }

    static String emitMbaMultiply(java.lang.String text, java.lang.String textAlt) {
        return "(" + text + " * " + text + ")";
    }

    static String emitMbaAddSecondary(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "((" + text + " * (" + text + " ^ 0u)) + ((" + text + " & " + text + ") & 0u))";
    }

    static String emitMbaAddExtended(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "((" + text + " ^ " + text + ") + ((" + text + " & " + text + ") << 1))";
    }

    static String emitAddXorZero(java.lang.String text, java.lang.String textAlt) {
        return "(" + text + " + (" + text + " ^ 0ull))";
    }

    static String emitMbaAddAlt(java.lang.String text, java.lang.String textAlt) {
        return "(" + text + " + " + text + ")";
    }

    static String emitMbaBitAndAlt(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "((" + text + " | " + text + ") + (" + text + " & " + text + "))";
    }

    static String emitMbaXor(java.lang.String text, java.lang.String textAlt) {
        return "(" + text + " ^ " + text + ")";
    }

    static String emitOrMinusAnd(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "((" + text + " | " + text + ") & ~(" + text + " & " + text + "))";
    }

    static String emitMbaBitAnd(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "((" + text + " & ~" + text + ") | (~" + text + " & " + text + "))";
    }

    static String emitMbaXorAlt(java.lang.String text, java.lang.String textAlt) {
        return "(" + text + " ^ " + text + ")";
    }

    static String emitMbaAddExtended(java.lang.String text) {
        return "uint8_t _f=" + text + "(bc,pc,0u,1u); pc++; ";
    }

    static String emitDupX1Handler(java.lang.String text) {
        return "{ " + text + "if(_f==0){if(sp<3||sp>=stack_cap)return VM_STATE_EXCEPTION;StackValue v1=stack[sp-1],v2=stack[sp-2],v3=stack[sp-3];stack[sp-3]=v1;stack[sp-2]=v3;stack[sp-1]=v2;stack[sp++]=v1;}else if(_f==1){if(sp<2||sp>=stack_cap)return VM_STATE_EXCEPTION;StackValue v1=stack[sp-1],v2=stack[sp-2];stack[sp-2]=v1;stack[sp-1]=v2;stack[sp++]=v1;}else return VM_STATE_EXCEPTION; }";
    }

    static String emitDup2Handler(java.lang.String text) {
        return "{ " + text + "if(_f==0){if(sp<2||sp+2>stack_cap)return VM_STATE_EXCEPTION;StackValue v1=stack[sp-1],v2=stack[sp-2];stack[sp++]=v2;stack[sp++]=v1;}else if(_f==1){if(sp<1||sp>=stack_cap)return VM_STATE_EXCEPTION;stack[sp]=stack[sp-1];sp++;}else return VM_STATE_EXCEPTION; }";
    }

    static String emitDup2X1Handler(java.lang.String text) {
        return "{ " + text + "if(_f==0){if(sp<3||sp+2>stack_cap)return VM_STATE_EXCEPTION;StackValue v1=stack[sp-1],v2=stack[sp-2],v3=stack[sp-3];stack[sp-3]=v2;stack[sp-2]=v1;stack[sp-1]=v3;stack[sp++]=v2;stack[sp++]=v1;}else if(_f==1){if(sp<2||sp>=stack_cap)return VM_STATE_EXCEPTION;StackValue v1=stack[sp-1],v2=stack[sp-2];stack[sp-2]=v1;stack[sp-1]=v2;stack[sp++]=v1;}else return VM_STATE_EXCEPTION; }";
    }

    static String emitDup2X1HandlerAlt(java.lang.String text) {
        return "{ " + text + "if(_f==0){if(sp<4||sp+2>stack_cap)return VM_STATE_EXCEPTION;StackValue v1=stack[sp-1],v2=stack[sp-2],v3=stack[sp-3],v4=stack[sp-4];stack[sp-4]=v2;stack[sp-3]=v1;stack[sp-2]=v4;stack[sp-1]=v3;stack[sp++]=v2;stack[sp++]=v1;}else if(_f==1){if(sp<3||sp+2>stack_cap)return VM_STATE_EXCEPTION;StackValue v1=stack[sp-1],v2=stack[sp-2],v3=stack[sp-3];stack[sp-3]=v2;stack[sp-2]=v1;stack[sp-1]=v3;stack[sp++]=v2;stack[sp++]=v1;}else if(_f==2){if(sp<3||sp>=stack_cap)return VM_STATE_EXCEPTION;StackValue v1=stack[sp-1],v2=stack[sp-2],v3=stack[sp-3];stack[sp-3]=v1;stack[sp-2]=v3;stack[sp-1]=v2;stack[sp++]=v1;}else if(_f==3){if(sp<2||sp>=stack_cap)return VM_STATE_EXCEPTION;StackValue v1=stack[sp-1],v2=stack[sp-2];stack[sp-2]=v1;stack[sp-1]=v2;stack[sp++]=v1;}else return VM_STATE_EXCEPTION; }";
    }

    static String formatUnsupportedDupError(int count) {
        return "unsupported dup opcode 1";
    }

    static String emitMbaAddAlt(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3, java.lang.String text4) {
        return "uint32_t _site=(uint32_t)(op_pc-bc); uint8_t _tl=" + text + "(bc,pc,0u,1u); pc++; uint8_t _tk=" + text + "(bc,pc,0u,1u); pc++; if(_tl==0||_tl>240) return VM_STATE_EXCEPTION; char _tn[256]; for(uint8_t _ti=0;_ti<_tl;_ti++){uint8_t _eb=" + text + "(bc,pc,0u,1u); pc++; uint8_t _mk=aide_vm_lit_mask(_tk,(uint32_t)_ti,(uint32_t)method_variant_id,_site,(uint32_t)_tl," + text + "); _tn[_ti]=(char)aide_vm_lit_xor8(_eb,_mk,_site^((uint32_t)_tl<<8)^(uint32_t)_ti);} _tn[_tl]=0; jclass _tc=(*env)->FindClass(env,_tn); if(_tc==NULL||(*env)->ExceptionCheck(env)) { " + text + " }";
    }

    static String emitMbaAddHelper(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "{ uint32_t _site=(uint32_t)(op_pc-bc); uint8_t _tl=" + text + "(bc,pc,0u,1u); pc++; uint8_t _tk=" + text + "(bc,pc,0u,1u); pc++; if(_tl==0||_tl>240||sp>=stack_cap) return VM_STATE_EXCEPTION; char _tn[256]; for(uint8_t _ti=0;_ti<_tl;_ti++){uint8_t _eb=" + text + "(bc,pc,0u,1u); pc++; uint8_t _mk=aide_vm_lit_mask(_tk,(uint32_t)_ti,(uint32_t)method_variant_id,_site,(uint32_t)_tl,VM_OP_LDC_CLASS); _tn[_ti]=(char)aide_vm_lit_xor8(_eb,_mk,_site^((uint32_t)_tl<<8)^(uint32_t)_ti);} _tn[_tl]=0; jclass _tc=vm_resolve_class_literal(env,_tn); if(_tc==NULL||(*env)->ExceptionCheck(env)) { " + text + " } stack[sp++].l=_tc; }";
    }

    static String emitNewObjectOrArrayPush(java.lang.String text, java.lang.String textAlt) {
        return "{ " + text + " if(sp>=stack_cap){(*env)->DeleteLocalRef(env,_tc);return VM_STATE_EXCEPTION;} jobject _o=(*env)->AllocObject(env,_tc); (*env)->DeleteLocalRef(env,_tc); if((*env)->ExceptionCheck(env)) { " + text + " } stack[sp++].l=_o; }";
    }

    static String emitObjectArrayLoad(java.lang.String text, java.lang.String textAlt) {
        return "if(sp<1) return VM_STATE_EXCEPTION; { " + text + " jint _n=stack[--sp].i; if(sp>=stack_cap){(*env)->DeleteLocalRef(env,_tc);return VM_STATE_EXCEPTION;} jobjectArray _a=(*env)->NewObjectArray(env,_n,_tc,NULL); (*env)->DeleteLocalRef(env,_tc); if((*env)->ExceptionCheck(env)) { " + text + " } stack[sp++].l=(jobject)_a; }";
    }

    static String emitNewObjectOrArrayPush(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
        return "if(sp<1) return VM_STATE_EXCEPTION; { " + text + " jobject _o=stack[sp-1].l; if(_o!=NULL && !(*env)->IsInstanceOf(env,_o,_tc)){(*env)->DeleteLocalRef(env,_tc); jclass _cc=(*env)->FindClass(env,\"java/lang/ClassCastException\"); if(_cc!=NULL)(*env)->ThrowNew(env,_cc,_tn); if(_cc!=NULL)(*env)->DeleteLocalRef(env,_cc); " + text + " } (*env)->DeleteLocalRef(env,_tc); if((*env)->ExceptionCheck(env)) { " + text + " } }";
    }

    static String emitNewObjectOrArrayPushAlt(java.lang.String text, java.lang.String textAlt) {
        return "if(sp<1) return VM_STATE_EXCEPTION; { " + text + " jobject _o=stack[sp-1].l; stack[sp-1].i=(_o!=NULL && (*env)->IsInstanceOf(env,_o,_tc))?1:0; (*env)->DeleteLocalRef(env,_tc); if((*env)->ExceptionCheck(env)) { " + text + " } }";
    }

    static String emitMbaAddHelper(java.lang.String text) {
        return "unknown type opcode 0x" + text;
    }

    static String emitPathHashUpdate(java.lang.String text, int count, int countAlt, int count2) {
        return "aide_path_hash ^= 0x" + text + "ULL + ((uint64_t)(uint32_t)(pc - bc) << 1); aide_vm_noise = (aide_vm_noise << 1) | (aide_vm_noise >> 1); ";
    }

    static String emitMbaAddAlt(java.lang.String text) {
        return " if (((uint32_t)(aide_path_hash ^ aide_key_chain) & 0x7FFFFu) == 0x" + text + "u) { vf ^= (uint32_t)aide_vm_noise; }";
    }

    static String emitMbaAdd(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
        return "abcabc" + text;
    }

    static String appendSlotA(java.lang.String text) {
        return text + "_a";
    }

    static String appendLaneBSuffixAlt(java.lang.String text) {
        return text + "_b";
    }

    static String appendSlotB(java.lang.String text) {
        return text + "_b";
    }

    static String appendLaneASuffixHelper(java.lang.String text) {
        return text + "_a";
    }

    static String appendSlotM(java.lang.String text) {
        return text + "_m";
    }

    static String appendLaneASuffix(java.lang.String text) {
        return text + "_a";
    }

    static String appendLaneBSuffixExtended(java.lang.String text) {
        return text + "_b";
    }

    static String appendLaneBSuffixHelper(java.lang.String text) {
        return text + "_b";
    }

    static String appendLaneASuffixExtended(java.lang.String text) {
        return text + "_a";
    }

    static String emitKeyChainUpdate(java.lang.String text, int count, int countAlt, java.lang.String textAlt, java.lang.String text2) {
        return "aide_key_chain ^= 0x" + text + "ULL + ((uint64_t)(uint32_t)sp << 11) + (uint64_t)(uint32_t)(pc - bc); aide_key_chain = (aide_key_chain << 1) | (aide_key_chain >> 1); if (((uint32_t)(aide_key_chain ^ aide_vm_noise ^ aide_stack_key) & 0xFFFFF000u) == 0x" + text + "u) { aide_path_hash ^= aide_key_chain; } " + text;
    }

    static String appendOpcodeSuffix(java.lang.String text) {
        return text + "_op";
    }

    static String appendOpSuffix(java.lang.String text) {
        return text + "_op";
    }

    static String appendOpSuffixAlt(java.lang.String text) {
        return text + "_op";
    }

    static String appendOpSuffixHelper(java.lang.String text) {
        return text + "_op";
    }

    static String appendQuadrantZeroSuffix(java.lang.String text) {
        return text + "_q0";
    }

    static String appendQuadrantOneSuffix(java.lang.String text) {
        return text + "_q1";
    }

    static String appendQuadrantTwoSuffix(java.lang.String text) {
        return text + "_q2";
    }

    static String appendQuadrantThreeSuffix(java.lang.String text) {
        return text + "_q3";
    }

    static String appendOpSuffixSecondary(java.lang.String text) {
        return text + "_op";
    }

    static String appendOpSuffixExtended(java.lang.String text) {
        return text + "_op";
    }

    static String appendLaneASuffixAlt(java.lang.String text) {
        return text + "_a";
    }

    static String appendLaneBSuffix(java.lang.String text) {
        return text + "_b";
    }

    static String appendLaneASuffixSecondary(java.lang.String text) {
        return text + "_a";
    }

    static String appendLaneBSuffixSecondary(java.lang.String text) {
        return text + "_b";
    }

    static String appendU8Suffix(java.lang.String text) {
        return text + "_u8";
    }

    static String appendU16Suffix(java.lang.String text) {
        return text + "_u16";
    }

    static String appendI16Suffix(java.lang.String text) {
        return text + "_i16";
    }

    static String appendI32Suffix(java.lang.String text) {
        return text + "_i32";
    }

    static String appendI64Suffix(java.lang.String text) {
        return text + "_i64";
    }

    static String appendF32Suffix(java.lang.String text) {
        return text + "_f32";
    }

    static String appendF64Suffix(java.lang.String text) {
        return text + "_f64";
    }

    static String emitMbaAddSecondary(java.lang.String text, java.lang.String textAlt) {
        return "{ uint8_t w=" + text + "(bc, pc, 0u, 1u); pc++; uint32_t skip=(w&3u)==0u?2u:((w&3u)==1u?4u:8u); vf^=(uint32_t)" + text + "(bc, pc, 0u, skip); pc+=skip; }";
    }

    static String emitMbaBitAnd(java.lang.String text) {
        return "{ uint32_t k=(uint32_t)" + text + "(bc, pc); pc+=4; uint32_t r=(k ^ vf ^ (uint32_t)aide_vm_noise ^ (aide_dispatch_tick * 0x45D9F3Bu)); vf ^= (r << ((r & 7u) + 1u)) | (r >> (31u - (r & 7u))); aide_vm_noise ^= ((uint64_t)r << ((k >> 29u) & 7u)) + 0xD6E8FEB86659FD93ULL; aide_vm_noise = (aide_vm_noise << 11) | (aide_vm_noise >> 53); }";
    }

    static String emitPushIntImmediate(java.lang.String text) {
        return "if (sp >= stack_cap) return VM_STATE_EXCEPTION; stack[sp++].i = " + text + "(bc, pc); pc += 4;";
    }

    static String emitPushLongImmediate(java.lang.String text) {
        return "if (sp >= stack_cap) return VM_STATE_EXCEPTION; stack[sp++].j = " + text + "(bc, pc); pc += 8;";
    }

    static String emitPushFloatImmediate(java.lang.String text) {
        return "if (sp >= stack_cap) return VM_STATE_EXCEPTION; stack[sp++].f = " + text + "(bc, pc); pc += 4;";
    }

    static String emitPushDoubleImmediate(java.lang.String text) {
        return "if (sp >= stack_cap) return VM_STATE_EXCEPTION; stack[sp++].d = " + text + "(bc, pc); pc += 8;";
    }

    static String emitVmMethodCallHandlerAlt(java.lang.String text) {
        return "{ uint8_t r = " + text + "(bc, pc, 0u, 1u); pc++; if ((int)r >= local_count || sp >= stack_cap) { aide_vm_last_reason=((int)r >= local_count)?30u:31u; aide_vm_last_mid=r; aide_vm_last_argc=(uint32_t)local_count; return VM_STATE_EXCEPTION; } stack[sp++] = locals[r]; }";
    }

    static String emitVmMethodCallHandler(java.lang.String text) {
        return "{ uint8_t r = " + text + "(bc, pc, 0u, 1u); pc++; if ((int)r >= local_count || sp <= 0) { aide_vm_last_reason=((int)r >= local_count)?32u:33u; aide_vm_last_mid=r; aide_vm_last_argc=(uint32_t)local_count; return VM_STATE_EXCEPTION; } locals[r] = stack[--sp]; }";
    }

    static String emitVmMethodCallHandler(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
        return "{ uint8_t r = " + text + "(bc, pc, 0u, 1u); pc++; int16_t inc = " + text + "(bc, pc); pc += 2; if ((int)r >= local_count) { aide_vm_last_reason=34u; aide_vm_last_mid=r; aide_vm_last_argc=(uint32_t)local_count; return VM_STATE_EXCEPTION; } locals[r].i += (jint)inc; vf=" + text + "_vf_i32(locals[r].i, vf); }";
    }

    static String emitMbaAdd(java.lang.String text) {
        return "{ uint8_t n = " + text + "(bc, pc, 0u, 1u); pc++; if (sp < (int)n) return VM_STATE_EXCEPTION; sp -= (int)n; }";
    }

    static java.lang.String emitPopI32LaneA(java.lang.String text) {
        return "if (sp < 1) return VM_STATE_EXCEPTION; cm_i32_a = stack[--sp].i; cm_i6";
    }

    static java.lang.String emitPopIntGuard(java.lang.String text) {
        return "if (sp < 1) return VM_STATE_EXCEPTION; cm_i32_b = stack[--sp].i; cm_i6";
    }

    static java.lang.String emitPushIntGuard(java.lang.String text) {
        return "if (sp >= stack_cap) return VM_STATE_EXCEPTION; stack[sp++].i = cm_i32";
    }

    static String emitI32NotLaneA(java.lang.String text) {
        return "cm_i32_a = (jint)~((uint32_t)cm_i32_a); vf=" + text + "_vf_i32(cm_i32_a, vf);";
    }

    static String emitI32NotLaneB(java.lang.String text) {
        return "cm_i32_b = (jint)~((uint32_t)cm_i32_b); vf=" + text + "_vf_i32(cm_i32_b, vf);";
    }

    static String emitI32IncLaneA(java.lang.String text) {
        return "cm_i32_a = (jint)((uint32_t)cm_i32_a + 1u); vf=" + text + "_vf_i32(cm_i32_a, vf);";
    }

    static String emitI32IncLaneB(java.lang.String text) {
        return "cm_i32_b = (jint)((uint32_t)cm_i32_b + 1u); vf=" + text + "_vf_i32(cm_i32_b, vf);";
    }

    static java.lang.String emitI32MbaOpSecondary(java.lang.String text97) {
        return "{ jint _old=cm_i32_a; cm_i32_a = (jint)((uint32_t)cm_i32_a + (uint32_t";
    }

    static String emitI32NandAB(java.lang.String text) {
        return "cm_i32_a = (jint)~((uint32_t)cm_i32_a & (uint32_t)cm_i32_b); vf=" + text + "_vf_i32(cm_i32_a, vf);";
    }

    static java.lang.String emitMbaOrComplement(java.lang.String text) {
        return "cm_i32_a = (jint)~((uint32_t)cm_i32_a | (uint32_t)cm_i32_b); vf=" + text + "_vf_i32(cm_i32_a, vf);";
    }

    static java.lang.String emitI32NandAT(java.lang.String text) {
        return "cm_i32_a = (jint)~((uint32_t)cm_i32_a & (uint32_t)cm_i32_t); vf=" + text + "_vf_i32(cm_i32_a, vf);";
    }

    static java.lang.String emitI32NandBT(java.lang.String text) {
        return "cm_i32_b = (jint)~((uint32_t)cm_i32_b & (uint32_t)cm_i32_t); vf=" + text + "_vf_i32(cm_i32_b, vf);";
    }

    static java.lang.String emitI32MulMba(java.lang.String text) {
        return "cm_i32_a = (jint)((uint32_t)cm_i32_a * (uint32_t)cm_i32_b); vf=" + text + "_vf_i32(cm_i32_a, vf);";
    }

    static String emitI32DivRemZeroGuard(java.lang.String text, java.lang.String textAlt) {
        return "if (cm_i32_b == 0) { vm_throw_arith(env, \"/ by zero\"); " + text + " } else { cm_i32_a = (cm_i32_a == (jint)0x80000000 && cm_i32_b == -1) ? cm_i32_a : (cm_i32_a / cm_i32_b); vf=" + text + "_vf_i32(cm_i32_a, vf); }";
    }

    static String emitI32DivRemZeroGuardAlt(java.lang.String text, java.lang.String textAlt) {
        return "if (cm_i32_b == 0) { vm_throw_arith(env, \"/ by zero\"); " + text + " } else { cm_i32_a = (cm_i32_a == (jint)0x80000000 && cm_i32_b == -1) ? 0 : (cm_i32_a % cm_i32_b); vf=" + text + "_vf_i32(cm_i32_a, vf); }";
    }

    static java.lang.String emitI32ShlMbaAlt(java.lang.String text) {
        return "cm_i32_a = (jint)(cm_i32_a << (cm_i32_b & 0x1F)); vf=" + text + "_vf_i32(cm_i32_a, vf);";
    }

    static java.lang.String emitI32ShrMba(java.lang.String text) {
        return "cm_i32_a = (jint)(cm_i32_a >> (cm_i32_b & 0x1F)); vf=" + text + "_vf_i32(cm_i32_a, vf);";
    }

    static java.lang.String emitI32UshrMba(java.lang.String text) {
        return "cm_i32_a = (jint)((uint32_t)cm_i32_a >> (cm_i32_b & 0x1F)); vf=" + text + "_vf_i32(cm_i32_a, vf);";
    }

    static java.lang.String emitPopI64LaneA(java.lang.String text) {
        return "if (sp < 1) return VM_STATE_EXCEPTION; cm_i64_a = stack[--sp].j; cm_i3";
    }

    static java.lang.String emitPopI64LaneB(java.lang.String text) {
        return "if (sp < 1) return VM_STATE_EXCEPTION; cm_i64_b = stack[--sp].j; cm_i3";
    }

    static java.lang.String emitPushI64LaneA(java.lang.String text) {
        return "if (sp >= stack_cap) return VM_STATE_EXCEPTION; stack[sp++].j = cm_i64";
    }

    static java.lang.String emitI64NotLaneA(java.lang.String text) {
        return "cm_i64_a = (jlong)~((uint64_t)cm_i64_a); vf=" + text + "_vf_i32((jint)(((uint64_t)cm_i64_a) ^ (((uint64_t)cm_i64_a) >> 32)), vf);";
    }

    static java.lang.String emitI64NotLaneB(java.lang.String text) {
        return "cm_i64_b = (jlong)~((uint64_t)cm_i64_b); vf=" + text + "_vf_i32((jint)(((uint64_t)cm_i64_b) ^ (((uint64_t)cm_i64_b) >> 32)), vf);";
    }

    static java.lang.String emitI64IncLaneA(java.lang.String text) {
        return "cm_i64_a = (jlong)((uint64_t)cm_i64_a + 1ULL); vf=" + text + "_vf_i32((jint)(((uint64_t)cm_i64_a) ^ (((uint64_t)cm_i64_a) >> 32)), vf);";
    }

    static java.lang.String emitI64MbaOp(java.lang.String text) {
        return "cm_i64_b = (jlong)((uint64_t)cm_i64_b + 1ULL); vf=" + text + "_vf_i32((jint)(((uint64_t)cm_i64_b) ^ (((uint64_t)cm_i64_b) >> 32)), vf);";
    }

    static java.lang.String emitI64AddMba(java.lang.String text) {
        return "cm_i64_a = (jlong)((uint64_t)cm_i64_a + (uint64_t)cm_i64_b); vf=" + text + "_vf_i32((jint)(((uint64_t)cm_i64_a) ^ (((uint64_t)cm_i64_a) >> 32)), vf);";
    }

    static java.lang.String emitI64NandAB(java.lang.String text) {
        return "cm_i64_a = (jlong)~((uint64_t)cm_i64_a & (uint64_t)cm_i64_b); vf=" + text + "_vf_i32((jint)(((uint64_t)cm_i64_a) ^ (((uint64_t)cm_i64_a) >> 32)), vf);";
    }

    static java.lang.String emitI64NorAB(java.lang.String text) {
        return "cm_i64_a = (jlong)~((uint64_t)cm_i64_a | (uint64_t)cm_i64_b); vf=" + text + "_vf_i32((jint)(((uint64_t)cm_i64_a) ^ (((uint64_t)cm_i64_a) >> 32)), vf);";
    }

    static java.lang.String emitI64NandAT(java.lang.String text) {
        return "cm_i64_a = (jlong)~((uint64_t)cm_i64_a & (uint64_t)cm_i64_t); vf=" + text + "_vf_i32((jint)(((uint64_t)cm_i64_a) ^ (((uint64_t)cm_i64_a) >> 32)), vf);";
    }

    static java.lang.String emitI64NandBT(java.lang.String text) {
        return "cm_i64_b = (jlong)~((uint64_t)cm_i64_b & (uint64_t)cm_i64_t); vf=" + text + "_vf_i32((jint)(((uint64_t)cm_i64_b) ^ (((uint64_t)cm_i64_b) >> 32)), vf);";
    }

    static java.lang.String emitI64MulMba(java.lang.String text) {
        return "cm_i64_a = (jlong)((uint64_t)cm_i64_a * (uint64_t)cm_i64_b); vf=" + text + "_vf_i32((jint)(((uint64_t)cm_i64_a) ^ (((uint64_t)cm_i64_a) >> 32)), vf);";
    }

    static String emitXorAndMix(java.lang.String text, java.lang.String textAlt) {
        return "if (cm_i64_b == 0) { vm_throw_arith(env, \"/ by zero\"); " + text + " } else { cm_i64_a = (cm_i64_a == (jlong)0x8000000000000000ULL && cm_i64_b == -1) ? cm_i64_a : (cm_i64_a / cm_i64_b); vf=" + text + "_vf_i32((jint)(((uint64_t)cm_i64_a) ^ (((uint64_t)cm_i64_a) >> 32)), vf); }";
    }

    static String emitI64DivRemZeroGuard(java.lang.String text, java.lang.String textAlt) {
        return "if (cm_i64_b == 0) { vm_throw_arith(env, \"/ by zero\"); " + text + " } else { cm_i64_a = (cm_i64_a == (jlong)0x8000000000000000ULL && cm_i64_b == -1) ? 0 : (cm_i64_a % cm_i64_b); vf=" + text + "_vf_i32((jint)(((uint64_t)cm_i64_a) ^ (((uint64_t)cm_i64_a) >> 32)), vf); }";
    }

    static java.lang.String emitI32ShlMba(java.lang.String text) {
        return "cm_i64_a = (jlong)(cm_i64_a << (cm_i32_b & 0x3F)); vf=" + text + "_vf_i32((jint)(((uint64_t)cm_i64_a) ^ (((uint64_t)cm_i64_a) >> 32)), vf);";
    }

    static java.lang.String emitI32MbaOp(java.lang.String text) {
        return "cm_i64_a = (jlong)(cm_i64_a >> (cm_i32_b & 0x3F)); vf=" + text + "_vf_i32((jint)(((uint64_t)cm_i64_a) ^ (((uint64_t)cm_i64_a) >> 32)), vf);";
    }

    static java.lang.String emitI32MbaOpAlt(java.lang.String text) {
        return "cm_i64_a = (jlong)((uint64_t)cm_i64_a >> (cm_i32_b & 0x3F)); vf=" + text + "_vf_i32((jint)(((uint64_t)cm_i64_a) ^ (((uint64_t)cm_i64_a) >> 32)), vf);";
    }

    static java.lang.String emitStackIntBinaryOp(java.lang.String text94, java.lang.String text95, java.lang.String text96) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { jint a=stack[sp-1].i, b";
    }

    static java.lang.String emitStackIntBinaryOpAlt(java.lang.String text91, java.lang.String text92, java.lang.String text93) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { jint a=stack[sp-1].i, b";
    }

    static java.lang.String emitCSnippetSecondary(java.lang.String text89, java.lang.String text90) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)st";
    }

    static java.lang.String emitStackIntBinaryOpAlt(java.lang.String text87, java.lang.String text88) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { jint a=stack[sp-1].i,b=";
    }

    static java.lang.String emitStackIntBinaryOp(java.lang.String text85, java.lang.String text86) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { jint a=stack[sp-1].i,b=";
    }

    static java.lang.String emitCSnippetHelper(java.lang.String text83, java.lang.String text84) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)st";
    }

    static java.lang.String emitCSnippetStrict(java.lang.String text81, java.lang.String text82) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)st";
    }

    static java.lang.String emitCSnippetExtended(java.lang.String text79, java.lang.String text80) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)st";
    }

    static java.lang.String emitStackIntBinaryOp(java.lang.String text) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].i = stack[sp-";
    }

    static java.lang.String emitStackIntBinaryOpSecondary(java.lang.String text) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].i = stack[sp-";
    }

    static java.lang.String emitStackIntBinaryOpAlt(java.lang.String text) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].i = (jint)((u";
    }

    static java.lang.String emitCSnippetSafe(java.lang.String text77, java.lang.String text78) {
        return "if (sp < 1) return VM_STATE_EXCEPTION; { uint32_t a=(uint32_t)stack[sp";
    }

    static java.lang.String emitCSnippetDirect(java.lang.String text75, java.lang.String text76) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)st";
    }

    static java.lang.String emitCSnippetFull(java.lang.String text73, java.lang.String text74) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)st";
    }

    static java.lang.String emitCSnippetScoped(java.lang.String text71, java.lang.String text72) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)st";
    }

    static java.lang.String emitStackLongBinaryOp(java.lang.String text69, java.lang.String text70) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { jlong a=stack[sp-1].j,b";
    }

    static java.lang.String emitStackLongBinaryOpAlt(java.lang.String text67, java.lang.String text68) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { jlong a=stack[sp-1].j,b";
    }

    static java.lang.String emitCSnippetFast(java.lang.String text65, java.lang.String text66) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)st";
    }

    static java.lang.String emitCSnippetCompact(java.lang.String text63, java.lang.String text64) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)st";
    }

    static java.lang.String emitCSnippet(java.lang.String text61, java.lang.String text62) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)st";
    }

    static java.lang.String emitStackLongBinaryOp(java.lang.String text) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].j = stack[sp-";
    }

    static java.lang.String emitStackLongBinaryOpSecondary(java.lang.String text) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].j = stack[sp-";
    }

    static java.lang.String emitStackLongBinaryOpAlt(java.lang.String text) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].j = (jlong)((";
    }

    static java.lang.String emitCSnippetAlt(java.lang.String text59, java.lang.String text60) {
        return "if (sp < 1) return VM_STATE_EXCEPTION; { uint64_t a=(uint64_t)stack[sp";
    }

    static java.lang.String emitLongCompareHandler(java.lang.String text58) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { jlong x=stack[sp-1].j,y";
    }

    static java.lang.String emitFloatCompareHandler(java.lang.String text57) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { jfloat x=stack[sp-1].f,";
    }

    static java.lang.String emitFloatCompareHandlerAlt(java.lang.String text56) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { jfloat x=stack[sp-1].f,";
    }

    static java.lang.String emitDoubleCompareHandler(java.lang.String text55) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { jdouble x=stack[sp-1].d";
    }

    static java.lang.String emitDoubleCompareHandlerAlt(java.lang.String text54) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { jdouble x=stack[sp-1].d";
    }

    static java.lang.String emitGotoJumpHandler(java.lang.String text) {
        return "{ uint16_t t=" + text + "(bc, pc); pc=bc+t; }";
    }

    static java.lang.String emitFlagI32Op(java.lang.String text, java.lang.String textAlt) {
        return "if (sp < 1) return VM_STATE_EXCEPTION; { jint v=stack[--sp].i; vf=" + text + "_vf_i32(v, vf); uint16_t t=Z(bc, pc); pc+=2; if (v == 0) pc=bc+t; }";
    }

    static java.lang.String emitFlagI32OpStrict(java.lang.String text, java.lang.String textAlt) {
        return "if (sp < 1) return VM_STATE_EXCEPTION; { jint v=stack[--sp].i; vf=" + text + "_vf_i32(v, vf); uint16_t t=Z(bc, pc); pc+=2; if (v != 0) pc=bc+t; }";
    }

    static java.lang.String emitFlagI32OpAlt(java.lang.String text, java.lang.String textAlt) {
        return "if (sp < 1) return VM_STATE_EXCEPTION; { jint v=stack[--sp].i; vf=" + text + "_vf_i32(v, vf); uint16_t t=Z(bc, pc); pc+=2; if (v < 0) pc=bc+t; }";
    }

    static java.lang.String emitFlagI32OpSecondary(java.lang.String text, java.lang.String textAlt) {
        return "if (sp < 1) return VM_STATE_EXCEPTION; { jint v=stack[--sp].i; vf=" + text + "_vf_i32(v, vf); uint16_t t=Z(bc, pc); pc+=2; if (v >= 0) pc=bc+t; }";
    }

    static java.lang.String emitFlagI32OpHelper(java.lang.String text, java.lang.String textAlt) {
        return "if (sp < 1) return VM_STATE_EXCEPTION; { jint v=stack[--sp].i; vf=" + text + "_vf_i32(v, vf); uint16_t t=Z(bc, pc); pc+=2; if (v > 0) pc=bc+t; }";
    }

    static java.lang.String emitFlagI32OpExtended(java.lang.String text, java.lang.String textAlt) {
        return "if (sp < 1) return VM_STATE_EXCEPTION; { jint v=stack[--sp].i; vf=" + text + "_vf_i32(v, vf); uint16_t t=Z(bc, pc); pc+=2; if (v <= 0) pc=bc+t; }";
    }

    static java.lang.String formatIfSpReturnScoped(java.lang.String text52, java.lang.String text53) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; { jint b=stack[--sp].i,a=stack[";
    }

    static java.lang.String formatIfSpReturn(java.lang.String text50, java.lang.String text51) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; { jint b=stack[--sp].i,a=stack[";
    }

    static java.lang.String formatIfSpReturnDirect(java.lang.String text48, java.lang.String text49) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; { jint b=stack[--sp].i,a=stack[";
    }

    static String emitFlagCmpI32Op(java.lang.String text, java.lang.String textAlt) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; { jint b=stack[--sp].i,a=stack[--sp].i; vf=" + text + "_vf_cmp_i32(a,b,vf); uint16_t t=" + text + "(bc, pc); pc+=2; if (a >= b) pc=bc+t; }";
    }

    static java.lang.String formatIfSpReturnAlt(java.lang.String text46, java.lang.String text47) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; { jint b=stack[--sp].i,a=stack[";
    }

    static java.lang.String formatIfSpReturnFull(java.lang.String text44, java.lang.String text45) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; { jint b=stack[--sp].i,a=stack[";
    }

    static java.lang.String formatIfSpReturnAlt(java.lang.String text43) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; { jobject b=stack[--sp].l,a=sta";
    }

    static java.lang.String formatIfSpReturn(java.lang.String text42) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; { jobject b=stack[--sp].l,a=sta";
    }

    static java.lang.String emitCSnippet(java.lang.String text41) {
        return "if (sp < 1) return VM_STATE_EXCEPTION; { jobject v=stack[--sp].l; uint";
    }

    static java.lang.String emitCSnippetAlt(java.lang.String text40) {
        return "if (sp < 1) return VM_STATE_EXCEPTION; { jobject v=stack[--sp].l; uint";
    }

    static java.lang.String emitCSnippet(java.lang.String text35, java.lang.String text36, java.lang.String text37, java.lang.String text38, java.lang.String text39) {
        return "if (sp < 1) return VM_STATE_EXCEPTION; { jint key=stack[--sp].i; uint1";
    }

    static String emitMbaAdd(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3, java.lang.String text4) {
        return "if (sp < 1) return VM_STATE_EXCEPTION; { jint key=stack[--sp].i; uint16_t tableId=" + text + "(bc, pc); pc+=2; const uint8_t *tp=bc+tableId; uint16_t deflt=" + text + "(bc, tp); tp+=2; uint16_t count=" + text + "(bc, tp); tp+=2; uint16_t target=deflt; for (uint16_t i=0;i<count;i++) { int32_t k=" + text + "(bc, tp); tp+=4; uint16_t t=" + text + "(bc, tp); tp+=2; if (k==key) { target=t; break; } } pc=bc+target; }";
    }

    static String emitVmFieldAccessHandler(java.lang.String text, java.lang.String textAlt) {
        return "{ uint16_t fid=" + text + "(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp>=stack_cap) return VM_STATE_EXCEPTION; vmp_static_field_ref *_fr=&static_fields[fid]; switch(_fr->desc[0]){case 'Z': stack[sp++].i=(jint)(*env)->GetStaticBooleanField(env,_fr->cls,_fr->fid); break; case 'B': stack[sp++].i=(jint)(*env)->GetStaticByteField(env,_fr->cls,_fr->fid); break; case 'C': stack[sp++].i=(jint)(*env)->GetStaticCharField(env,_fr->cls,_fr->fid); break; case 'S': stack[sp++].i=(jint)(*env)->GetStaticShortField(env,_fr->cls,_fr->fid); break; default: stack[sp++].i=(*env)->GetStaticIntField(env,_fr->cls,_fr->fid); break;} if ((*env)->ExceptionCheck(env)) { " + text + " } }";
    }

    static String emitVmFieldAccessHandlerStrict(java.lang.String text, java.lang.String textAlt) {
        return "{ uint16_t fid=" + text + "(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp<1) return VM_STATE_EXCEPTION; vmp_static_field_ref *_fr=&static_fields[fid]; jint _v=stack[--sp].i; switch(_fr->desc[0]){case 'Z': (*env)->SetStaticBooleanField(env,_fr->cls,_fr->fid,(_v != 0 ? JNI_TRUE : JNI_FALSE)); break; case 'B': (*env)->SetStaticByteField(env,_fr->cls,_fr->fid,(jbyte)_v); break; case 'C': (*env)->SetStaticCharField(env,_fr->cls,_fr->fid,(jchar)_v); break; case 'S': (*env)->SetStaticShortField(env,_fr->cls,_fr->fid,(jshort)_v); break; default: (*env)->SetStaticIntField(env,_fr->cls,_fr->fid,_v); break;} if ((*env)->ExceptionCheck(env)) { " + text + " } }";
    }

    static String emitVmFieldAccessHandlerFast(java.lang.String text, java.lang.String textAlt) {
        return "{ uint16_t fid=" + text + "(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp>=stack_cap) return VM_STATE_EXCEPTION; stack[sp++].j = (*env)->GetStaticLongField(env, static_fields[fid].cls, static_fields[fid].fid); if ((*env)->ExceptionCheck(env)) { " + text + " } }";
    }

    static String emitVmFieldAccessHandlerScoped(java.lang.String text, java.lang.String textAlt) {
        return "{ uint16_t fid=" + text + "(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp<1) return VM_STATE_EXCEPTION; (*env)->SetStaticLongField(env, static_fields[fid].cls, static_fields[fid].fid, stack[--sp].j); if ((*env)->ExceptionCheck(env)) { " + text + " } }";
    }

    static String emitVmFieldAccessHandlerDirect(java.lang.String text, java.lang.String textAlt) {
        return "{ uint16_t fid=" + text + "(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp>=stack_cap) return VM_STATE_EXCEPTION; stack[sp++].f = (*env)->GetStaticFloatField(env, static_fields[fid].cls, static_fields[fid].fid); if ((*env)->ExceptionCheck(env)) { " + text + " } }";
    }

    static String emitVmFieldAccessHandlerAlt(java.lang.String text, java.lang.String textAlt) {
        return "{ uint16_t fid=" + text + "(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp<1) return VM_STATE_EXCEPTION; (*env)->SetStaticFloatField(env, static_fields[fid].cls, static_fields[fid].fid, stack[--sp].f); if ((*env)->ExceptionCheck(env)) { " + text + " } }";
    }

    static String emitVmFieldAccessHandlerSecondary(java.lang.String text, java.lang.String textAlt) {
        return "{ uint16_t fid=" + text + "(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp>=stack_cap) return VM_STATE_EXCEPTION; stack[sp++].d = (*env)->GetStaticDoubleField(env, static_fields[fid].cls, static_fields[fid].fid); if ((*env)->ExceptionCheck(env)) { " + text + " } }";
    }

    static String emitVmFieldAccessHandlerHelper(java.lang.String text, java.lang.String textAlt) {
        return "{ uint16_t fid=" + text + "(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp<1) return VM_STATE_EXCEPTION; (*env)->SetStaticDoubleField(env, static_fields[fid].cls, static_fields[fid].fid, stack[--sp].d); if ((*env)->ExceptionCheck(env)) { " + text + " } }";
    }

    static String emitVmFieldAccessHandlerExtended(java.lang.String text, java.lang.String textAlt) {
        return "{ uint16_t fid=" + text + "(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp>=stack_cap) return VM_STATE_EXCEPTION; stack[sp++].l = (*env)->GetStaticObjectField(env, static_fields[fid].cls, static_fields[fid].fid); if ((*env)->ExceptionCheck(env)) { " + text + " } }";
    }

    static String emitVmFieldAccessHandler(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
        return "{ uint16_t fid=" + text + "(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp<1) return VM_STATE_EXCEPTION; aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); if ((*env)->ExceptionCheck(env)) { " + text + " } (*env)->SetStaticObjectField(env, static_fields[fid].cls, static_fields[fid].fid, stack[--sp].l); if ((*env)->ExceptionCheck(env)) { " + text + " } }";
    }

    static String emitVmMethodCallHandler(java.lang.String text, java.lang.String textAlt) {
        return "{ const uint8_t *call_pc=pc-1; uint16_t mid=" + text + "(bc,pc); pc+=2; aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); if((*env)->ExceptionCheck(env)) { " + text + " } if(vm_call_method(env,thiz,method_refs,method_ref_count,mid,stack,&sp,stack_cap)!=VM_STATE_OK) { int ex_handled=vm_handle_pending_exception(env,bc,ex_table,ex_table_count,ex_types,ex_type_count,(uint32_t)(call_pc-bc),stack,&sp,&pc); if(ex_handled>0) { } else return VM_STATE_EXCEPTION; } }";
    }

    static java.lang.String formatIfSpReturnFast(java.lang.String text33, java.lang.String text34) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; { jint idx=stack[--sp].i; jintA";
    }

    static java.lang.String formatIfSpReturnSafe(java.lang.String text31, java.lang.String text32) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; { jint idx=stack[--sp].i; jlong";
    }

    static String emitFloatArrayLoad(java.lang.String text29, java.lang.String text30) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; { jint idx=stack[--sp].i; jfloatArray arr=(jfloatArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, \"array nu";
    }

    static java.lang.String formatIfSpReturnSecondary(java.lang.String text27, java.lang.String text28) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; { jint idx=stack[--sp].i; jdoub";
    }

    static String emitObjectArrayLoadAlt(java.lang.String text25, java.lang.String text26) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; { jint idx=stack[--sp].i; jobjectArray arr=(jobjectArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, \"array ";
    }

    static java.lang.String formatIfSpReturnHelper(java.lang.String text23, java.lang.String text24) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; { jint idx=stack[--sp].i; jbyte";
    }

    static String emitCharArrayLoad(java.lang.String text21, java.lang.String text22) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; { jint idx=stack[--sp].i; jcharArray arr=(jcharArray)stack[--sp].l; if (arr==NULL) { throw_npe(env, \"array null";
    }

    static java.lang.String formatIfSpReturnCompact(java.lang.String text19, java.lang.String text20) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; { jint idx=stack[--sp].i; jshor";
    }

    static java.lang.String formatIfSpReturnExtended(java.lang.String text17, java.lang.String text18) {
        return "if (sp < 3) return VM_STATE_EXCEPTION; { StackValue v; memset(&v,0,siz";
    }

    static String emitLongArrayStore(java.lang.String text15, java.lang.String text16) {
        return "if (sp < 3) return VM_STATE_EXCEPTION; { StackValue v; memset(&v,0,sizeof(v)); v.j=stack[--sp].j; jint idx=stack[--sp].i; jlongArray arr=(jlongArray)s";
    }

    static java.lang.String formatIfSpReturnStrict(java.lang.String text13, java.lang.String text14) {
        return "if (sp < 3) return VM_STATE_EXCEPTION; { StackValue v; memset(&v,0,siz";
    }

    static String emitDoubleArrayStore(java.lang.String text11, java.lang.String text12) {
        return "if (sp < 3) return VM_STATE_EXCEPTION; { StackValue v; memset(&v,0,sizeof(v)); v.d=stack[--sp].d; jint idx=stack[--sp].i; jdoubleArray arr=(jdoubleArr";
    }

    static String emitObjectArrayStore(java.lang.String text8, java.lang.String text9, java.lang.String text10) {
        return "if (sp < 3) return VM_STATE_EXCEPTION; { jobject v=stack[--sp].l; jint idx=stack[--sp].i; jobjectArray arr=(jobjectArray)stack[--sp].l; if (arr==NULL)";
    }

    static String emitIntArrayStore(java.lang.String text6, java.lang.String text7) {
        return "if (sp < 3) return VM_STATE_EXCEPTION; { StackValue v; memset(&v,0,sizeof(v)); v.i=stack[--sp].i; jint idx=stack[--sp].i; jbyteArray arr=(jbyteArray)s";
    }

    static String emitIntArrayStoreSecondary(java.lang.String text4, java.lang.String text5) {
        return "if (sp < 3) return VM_STATE_EXCEPTION; { StackValue v; memset(&v,0,sizeof(v)); v.i=stack[--sp].i; jint idx=stack[--sp].i; jcharArray arr=(jcharArray)s";
    }

    static String emitIntArrayStoreAlt(java.lang.String text2, java.lang.String text3) {
        return "if (sp < 3) return VM_STATE_EXCEPTION; { StackValue v; memset(&v,0,sizeof(v)); v.i=stack[--sp].i; jint idx=stack[--sp].i; jshortArray arr=(jshortArray";
    }

    static String emitArrayLengthHandler(java.lang.String text, java.lang.String textAlt) {
        return "if (sp < 1) return VM_STATE_EXCEPTION; { jarray arr=(jarray)stack[sp-1].l; if (arr==NULL) { throw_npe(env, \"array null\"); " + text + " } jint len=0; if (aide_vm_shadow_length(env, shadow_arrays, 16, arr, &len) != VM_STATE_OK) { " + text + " } stack[sp-1].i=len; }";
    }

    static String emitNewArrayHandler(java.lang.String text, java.lang.String textAlt) {
        return "if (sp < 1) return VM_STATE_EXCEPTION; { uint8_t atype=" + text + "(bc, pc, 0u, 1u); pc++; jint n=stack[--sp].i; if (sp>=stack_cap) return VM_STATE_EXCEPTION; jobject arr=NULL; switch(atype){case 4: arr=(jobject)(*env)->NewBooleanArray(env,n); break; case 5: arr=(jobject)(*env)->NewCharArray(env,n); break; case 6: arr=(jobject)(*env)->NewFloatArray(env,n); break; case 7: arr=(jobject)(*env)->NewDoubleArray(env,n); break; case 8: arr=(jobject)(*env)->NewByteArray(env,n); break; case 9: arr=(jobject)(*env)->NewShortArray(env,n); break; case 10: arr=(jobject)(*env)->NewIntArray(env,n); break; case 11: arr=(jobject)(*env)->NewLongArray(env,n); break; default: return VM_STATE_EXCEPTION;} if ((*env)->ExceptionCheck(env)) { " + text + " } stack[sp++].l=arr; }";
    }

    static String emitMonitorEnterHandler(java.lang.String text, java.lang.String textAlt) {
        return "if (sp < 1) return VM_STATE_EXCEPTION; { jobject o=stack[--sp].l; if (o==NULL) { throw_npe(env, \"monitorenter null\"); " + text + " } if ((*env)->MonitorEnter(env,o)!=JNI_OK || (*env)->ExceptionCheck(env)) { " + text + " } }";
    }

    static String emitMonitorExitHandler(java.lang.String text, java.lang.String textAlt) {
        return "if (sp < 1) return VM_STATE_EXCEPTION; { jobject o=stack[--sp].l; if (o==NULL) { throw_npe(env, \"monitorexit null\"); " + text + " } if ((*env)->MonitorExit(env,o)!=JNI_OK || (*env)->ExceptionCheck(env)) { " + text + " } }";
    }

    static String emitVmBridgeCallHandler(java.lang.String text, java.lang.String textAlt) {
        return "{ uint16_t bid=" + text + "(bc, pc); pc+=2; if ((int)bid>=bridge_count) return VM_STATE_EXCEPTION; aide_vm_shadow_sync_preserve_exception(env, shadow_arrays, 16); if((*env)->ExceptionCheck(env)) { " + text + " } bridges[bid](env,thiz,locals,stack,&sp,local_count,stack_cap,&vm_state); if (vm_state!=VM_STATE_OK) { uint32_t _epc=(uint32_t)((pc-2-1)-bc); int _exh=0; for(int _ei=0;_ei<ex_table_count;_ei++){if(_epc>=ex_table[_ei].start_pc&&_epc<ex_table[_ei].end_pc){jthrowable _exo=(*env)->ExceptionOccurred(env);if(_exo==NULL)break;(*env)->ExceptionClear(env);if(ex_table[_ei].catch_type_idx==0xFFFFu){sp=0;stack[sp++].l=(jobject)_exo;pc=bc+ex_table[_ei].handler_pc;vm_state=VM_STATE_OK;_exh=1;break;}else{uint16_t _ti=ex_table[_ei].catch_type_idx;if((int)_ti<ex_type_count){jclass _ec=(*env)->FindClass(env,ex_types[_ti]);if(_ec==NULL||(*env)->ExceptionCheck(env)){(*env)->ExceptionClear(env);continue;}if((*env)->IsInstanceOf(env,_exo,_ec)){sp=0;stack[sp++].l=(jobject)_exo;pc=bc+ex_table[_ei].handler_pc;vm_state=VM_STATE_OK;_exh=1;(*env)->DeleteLocalRef(env,_ec);break;}(*env)->DeleteLocalRef(env,_ec);}if(!_exh){(*env)->Throw(env,_exo);}}(*env)->DeleteLocalRef(env,_exo);}} if(!_exh) return vm_state; } }";
    }

    static String emitMbaAddStrict(java.lang.String text) {
        return "unknown canonical opcode 0x" + text;
    }

    /* Recovered signature: body stripped from the protected build. */
    static java.util.function.Predicate createNonEmptyStringPredicate() {
        return (java.util.function.Predicate<java.lang.String>) java.lang.String::isEmpty;
    }

    /* 原版体（aide.ILi.LoO.w8okj2t）：invokedynamic BS[1] -> lambda$buildDispatcherCases$3(LoO$I0Ii)J，
       该方法体是 aload_0; getfield io1o:J; lreturn。原版 LoO$I0Ii 只有一个 long 分量 io1o（构造器
       (int,long,String,boolean) 与重建的 LoO_1$fromBodyFragments 同形，对应重建字段 order）。 */
    static java.util.function.ToLongFunction createEntryHashKeyExtractor() {
        return (java.util.function.ToLongFunction<VmDispatcherSourceEmitter.VmHandlerTemplate>) x -> x.order;
    }

    /* Recovered signature: body stripped from the protected build. */
    static java.util.function.ToLongFunction createEntryHashKeyExtractor(OpcodePermutationTable text2, long text3) {
        // lambda$getSwitchDispatcher$2: switch variant mix, folded by iiiLO0.
        return (java.lang.Object variantObj) -> {
            VmDispatcherSourceEmitter.VmHandlerTemplate variant = (VmDispatcherSourceEmitter.VmHandlerTemplate) variantObj;
            return finalizeSplitMixWord(variant.order ^ text2.getSecondarySeed() ^ text3);
        };
    }

    /**
     * Loads a stored VM code body. The text is byte-identical to what the native produced.
     */
    private static String vmBody(String name) {
        String res = "/dev/aide/vm/vmbodies/" + name + ".c";
        try (java.io.InputStream in = VmDispatcherSourceEmitter.class.getResourceAsStream(res)) {
            if (in == null) return null;
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream(1 << 17);
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
            return out.toString("UTF-8");
        } catch (java.io.IOException e) {
            return null;
        }
    }

    /* Native mixer: final fold of the dispatcher variant id. */
    static long finalizeSplitMixWord(long value) {
        long z = value;
        z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
        z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
        return z ^ (z >>> 31);
    }

    int emitMbaMultiply(int count) {
        int v = 13 * count + 18;
        while (v > 63) {
            v -= 57;
        }
        return v;
    }

    long emitMbaXor(long value) {
        long z = value;
        z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
        z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
        return z ^ (z >>> 31);
    }

    int emitMbaBitAnd(int count) {
        int v = count & 0xFF;
        int r = 0;
        for (int b = 0; b < 8; b++) {
            if (((v >> b) & 1) != 0) {
                r |= 1 << (7 - b);
            }
        }
        return r;
    }

    // Original LoO is compiled as a class extending java.lang.Record with native
    // members (javap); Java 17 forbids native in records, so mirror the original shape.
    private static final class VmHandlerTemplate {
        private final int opcode;
        private final long order;
        private final java.util.List<String> bodyFragments;
        private final boolean fragmented;

        VmHandlerTemplate(int opcode, long order, java.util.List<String> bodyFragments, boolean fragmented) {
            this.opcode = opcode;
            this.order = order;
            this.bodyFragments = bodyFragments;
            this.fragmented = fragmented;
        }

        VmHandlerTemplate(int opcode, long order, String body, boolean fragmented) {
            this(opcode, order, List.of(body), fragmented);
        }

        /* Recovered signature: body stripped from the protected build. */
        static java.lang.String formatRecordString(VmDispatcherSourceEmitter.VmHandlerTemplate vmHandlerTemplate) {
            return vmHandlerTemplate.toString();
        }

        /* 原版 w2d04fq 体：aload_0; invokedynamic ObjectMethods.hashCode(Lrec;)I; ireturn —— 转发到
           record 自身的 hashCode（原版该类的 hashCode 本身也是 native）。 */
        static int computeRecordHash(VmDispatcherSourceEmitter.VmHandlerTemplate vmHandlerTemplate) {
            return vmHandlerTemplate.hashCode();
        }

        public int opcode() {
            return this.opcode;
        }

        java.lang.String body() {
            return String.join(" ", this.bodyFragments);
        }

        public boolean fragmented() {
            return this.fragmented;
        }

        public long order() {
            return this.order;
        }

        public java.util.List<String> bodyFragments() {
            return this.bodyFragments;
        }

        public final java.lang.String toString() {
            return "I0Ii[opcode=" + this.opcode + ", order=" + this.order + ", bodyFragments=" + this.bodyFragments + ", fragmented=" + this.fragmented + "]";
        }

        public final int hashCode() {
            int h = this.opcode;
            h = 31 * h + Long.hashCode(this.order);
            h = 31 * h + java.util.Objects.hashCode(this.bodyFragments);
            h = 31 * h + Boolean.hashCode(this.fragmented);
            return h;
        }

        public final boolean equals(java.lang.Object input) {
            if (this == input) {
                return true;
            }
            if (!(input instanceof VmDispatcherSourceEmitter.VmHandlerTemplate)) {
                return false;
            }
            VmDispatcherSourceEmitter.VmHandlerTemplate other = (VmDispatcherSourceEmitter.VmHandlerTemplate) input;
            return this.opcode == other.opcode
                    && this.order == other.order
                    && this.fragmented == other.fragmented
                    && java.util.Objects.equals(this.bodyFragments, other.bodyFragments);
        }
    }

    public static final class MethodDispatchMetadata {
        public final long[] seedWords;
        public final String nameOrTagSecondary;
        public final byte[] rawBytes;
        public final String nameOrTagTertiary;
        public final long seedValue;
        public final long[][] seedWordsSecondary;
        public final boolean flag;
        public final String nameOrTag;

        public MethodDispatchMetadata(byte[] bytes, long[][] longArray, long seed, String text, String textAlt, String textNext) {
            this.rawBytes = bytes;
            this.seedWordsSecondary = longArray;
            this.seedWords = null;
            this.flag = false;
            this.seedValue = seed;
            this.nameOrTagSecondary = text;
            this.nameOrTag = textAlt;
            this.nameOrTagTertiary = textNext;
        }

        public MethodDispatchMetadata(byte[] data, long[] numbers, long value, String text, String textAlt, String text2) {
            this.rawBytes = data;
            this.seedWordsSecondary = new long[0][];
            this.seedWords = numbers;
            this.flag = true;
            this.seedValue = value;
            this.nameOrTagSecondary = text;
            this.nameOrTag = textAlt;
            this.nameOrTagTertiary = text2;
            this.noOpSeedHook(data, numbers, value, text, textAlt, text2);
        }


        private void noOpSeedHook(byte[] data, long[] numbers, long value, java.lang.String text, java.lang.String textAlt, java.lang.String text2) {

            // observed to have no side effects on any Java-visible surface

        }
    }

    private record CtxStructField(String name, String type, int size) {


        /* Recovered signature: body stripped from the protected build. */
        static int recordHashCode(VmDispatcherSourceEmitter.CtxStructField ctxStructField) {
            return ctxStructField.hashCode();
        }

        /* Recovered signature: body stripped from the protected build. */
        static java.lang.String recordToString(VmDispatcherSourceEmitter.CtxStructField ctxStructField) {
            return ctxStructField.toString();
        }
    }
}
