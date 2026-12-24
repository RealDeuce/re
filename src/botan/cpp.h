/**
 * @file botan/cpp.h C++ helpers for the Botan backends
 */
#pragma once

#include <bit>
#include <new>
#include <type_traits>
#include <re.h>


/* A C caller can pass values outside the range of a C++ enum. */
template<class E>
static auto enum_value(const E &value)
{
	return std::bit_cast<std::underlying_type_t<E>>(value);
}


/* No exception may cross the C API or a TCP helper callback. */
template<class F>
static int botan_call(F fn, int error = EPROTO) noexcept
{
	try {
		return fn();
	}
	catch (const std::bad_alloc &) {
		return ENOMEM;
	}
	catch (...) {
		return error;
	}
}


/* Construct C++ state in a libre reference-counted allocation. */
template<class T>
static int alloc_object(T **obj)
{
	void *p = mem_alloc(sizeof(T), nullptr);
	if (!p)
		return ENOMEM;

	int err = botan_call([&] {
		*obj = new (p) T;
		return 0;
	});
	if (err)
		mem_deref(p);
	else
		mem_destructor(p, [](void *ptr) { static_cast<T *>(ptr)->~T(); });

	return err;
}
