/**
 * @file no_delay.h
 * Switches off the Nagle algorithm if the network client supports it.
 */
#pragma once

namespace tinyssh {

/**
 * @brief Calls setNoDelay(true) for the network clients that have this method.
 *
 * SSH sends many small packets that the peer waits for. The Nagle algorithm would delay each
 * of them by up to 40 ms or more.
 */
template <class NetClient>
class NoDelay {
 public:
  /** Applies the setting to an open connection. */
  static void apply(NetClient &client) { set(client, 0); }

 private:
  template <class T>
  static auto set(T &client, int) -> decltype(client.setNoDelay(true), void()) {
    client.setNoDelay(true);
  }
  template <class T>
  static void set(T &, long) {}
};

}  // namespace tinyssh
