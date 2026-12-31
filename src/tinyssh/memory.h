/**
 * @file memory.h
 * Creation of objects on the heap that reports a lack of memory.
 */
#pragma once

#include <new>
#include <stdlib.h>
#include <utility>

namespace tinyssh {

/** Creates an object, or returns nullptr if there is not enough memory. Some cores have no std::nothrow. */
template <class T, class... Args>
T *createObject(Args &&...args) {
  void *memory = malloc(sizeof(T));
  return memory == nullptr ? nullptr : new (memory) T(std::forward<Args>(args)...);
}

/** Deletes an object from createObject() and sets the pointer to nullptr. */
template <class T>
void deleteObject(T *&object) {
  if (object == nullptr) return;
  object->~T();
  free(object);
  object = nullptr;
}

}  // namespace tinyssh
