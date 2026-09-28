#!/bin/bash
args=()
for arg in "$@"; do
  if [[ "$arg" == '-Zallow-features=new_uninit,offset_of' ]]; then
    args+=('-Zallow-features=new_uninit,offset_of,raw_ref_op,inline_const,c_str_literals,ptr_from_ref,allocator_api,strict_provenance')
  else
    args+=("$arg")
  fi
done
exec /usr/bin/rustc "${args[@]}"
