/**
 * @file subsystem.h
 * Interface for protocols which are provided by the SSH server, e.g. SFTP.
 */
#pragma once

template <class Server, class Client>
class TinySSHServer;

namespace tinyssh {

class SSHServerSession;

/**
 * @brief Processes the data of one channel. The object is deleted when the channel is closed.
 */
class SSHSubsystemHandler {
 public:
  virtual ~SSHSubsystemHandler() {}
  /**
   * Processes the received data and returns soon: it is called regularly. Use the channel
   * methods of the session to read and write, because write() can translate line ends. Returns
   * false to close the channel.
   */
  virtual bool process(SSHServerSession &session) = 0;
};

/**
 * @brief A protocol which can be requested by the clients. Register it with
 * TinySSHServer::addSubsystem(). It can only be used by one server.
 */
class SSHSubsystem {
 public:
  virtual ~SSHSubsystem() {}

  /**
   * Creates the object for a new channel with createObject(). It must have SSHSubsystemHandler as
   * its first base class. Returns nullptr to refuse the request.
   */
  virtual SSHSubsystemHandler *createHandler(const char *user) = 0;

 private:
  template <class Server, class Client>
  friend class ::TinySSHServer;
  friend class SSHServerSession;
  const char *name_ = nullptr;
  SSHSubsystem *next_ = nullptr;
};

}  // namespace tinyssh
