/**
 * @file connection.h
 * SSH connection layer (RFC 4254) with one session channel.
 */
#pragma once

#include "transport.h"

namespace tinyssh {

/**
 * @brief Adds a session channel to the transport: a byte stream in both directions with
 * flow control. A new channel can be opened after the previous one was closed.
 */
class SSHConnection : public SSHTransport {
 public:
  using SSHTransport::SSHTransport;

  ~SSHConnection() {
    tinytls::secureWipe(out_, sizeof(out_));
    tinytls::secureWipe(&in_, sizeof(in_));
  }

  /** True while data can be sent. */
  bool channelOpen() const { return alive() && channel_ == Channel::Open && !close_sent_ && !eof_sent_; }

  /** True after the channel was closed by both sides, and before the first one is opened. */
  bool channelClosed() const { return channel_ == Channel::None; }

  /** True if the peer will not send more data. */
  bool inputEnded() const { return eof_received_ || channel_ != Channel::Open || !alive(); }

  /** Number of received bytes. */
  size_t channelAvailable() const { return in_.available(); }

  /** Next received byte or -1, without removing it. */
  int channelPeek() const { return in_.peek(); }

  /** Next received byte, or -1. */
  int channelRead() {
    int result = in_.pop();
    if (result >= 0) growWindow();
    return result;
  }

  /** Reads up to len bytes and returns their number. */
  size_t channelRead(uint8_t *data, size_t len) {
    size_t n = 0;
    while (n < len && in_.available() > 0) data[n++] = (uint8_t)in_.pop();
    if (n > 0) growWindow();
    return n;
  }

  /** Writes to the output buffer, which is sent when it is full or with channelFlush(). */
  size_t channelWrite(const uint8_t *data, size_t len) {
    size_t done = 0;
    while (done < len) {
      if (!channelOpen()) return done;
      if (out_len_ == sizeof(out_) && !channelFlush()) return done;
      size_t n = sizeof(out_) - out_len_;
      if (n > len - done) n = len - done;
      memcpy(out_ + out_len_, data + done, n);
      out_len_ += n;
      done += n;
    }
    return done;
  }

  /** Number of bytes that can be written without waiting for the peer. */
  size_t channelWritable() const {
    if (!channelOpen() || exchangingKeys() || tx_window_ <= out_len_) return 0;
    return tx_window_ - out_len_;
  }

  /** Sends the output buffer. Waits while the peer cannot accept data. */
  bool channelFlush() {
    size_t pos = 0;
    uint32_t start = millis();
    while (pos < out_len_ && channelOpen()) {
      if (exchangingKeys() || tx_window_ == 0) {
        if (millis() - start > TINYSSH_WRITE_TIMEOUT_MS) {
          fail(SSHError::Timeout, ReasonConnectionLost, "the peer does not accept data");
          break;
        }
        poll(1);
        if (exchangingKeys() || tx_window_ == 0) delay(1);
        continue;
      }
      size_t n = out_len_ - pos;
      if (n > tx_window_) n = tx_window_;
      if (n > tx_max_packet_) n = tx_max_packet_;
      begin(MsgChannelData).u32(remote_id_).string(out_ + pos, n);
      if (!send()) break;
      tx_window_ -= (uint32_t)n;
      pos += n;
      start = millis();
    }
    bool ok = pos == out_len_;
    out_len_ = 0;
    return ok;
  }

  /** Tells the peer that no more data follows. */
  void sendEof() {
    channelFlush();
    if (!channelOpen()) return;
    begin(MsgChannelEof).u32(remote_id_);
    send();
    eof_sent_ = true;
  }

  /** Closes the channel. The connection stays open. */
  void closeChannel() {
    channelFlush();
    if (!alive() || channel_ != Channel::Open || close_sent_) return;
    sendEof();
    sendClose();
  }

  /**
   * Checks a silent peer, and closes the connection if it has disappeared without closing it.
   * Call it regularly after the login.
   */
  void keepAlive() {
    const uint32_t now = millis();
    if (now - lastReceived() < TINYSSH_KEEPALIVE_MS) {
      checks_ = 0;
      return;
    }
    // The peer needs time to answer, also if this method was not called for a long time
    if (checks_ > 0 && now - last_check_ < TINYSSH_KEEPALIVE_MS) return;
    if (++checks_ > 3) {
      fail(SSHError::Timeout, ReasonConnectionLost, "the peer does not answer");
      return;
    }
    last_check_ = now;
    begin(MsgGlobalRequest).string("keepalive@openssh.com").boolean(true);
    send();
  }

 protected:
  bool hasInput() const override { return in_.available() > 0; }

  /** State of the channel. */
  enum class Channel { None, Opening, Open };

  /** Processes a channel request. Returns true if it was accepted. */
  virtual bool onChannelRequest(Bytes type, PacketReader &reader) = 0;
  /** Server: decides if a channel can be opened. */
  virtual bool allowChannel() { return false; }
  /** The channel was opened by the peer. */
  virtual void onChannelOpened() {}
  /** Client: result of a request. */
  virtual void onChannelReply(bool) {}

  /** Client: asks for a session channel. */
  void openChannel() {
    resetChannel();
    channel_ = Channel::Opening;
    begin(MsgChannelOpen).string("session").u32(local_id_).u32(rx_window_).u32(maxRxPacket());
    send();
  }

  /** Processes the messages of the connection layer. */
  bool onConnectionMessage(uint8_t type, PacketReader &r) {
    if (type == MsgGlobalRequest) {
      r.string();
      if (r.boolean()) {  // also used by the peer to check if we are alive
        begin(MsgRequestFailure);
        send();
      }
      return true;
    }
    if (type == MsgRequestSuccess || type == MsgRequestFailure) return true;
    if (type == MsgChannelOpen) {
      onOpen(r);
      return true;
    }
    if (type < MsgChannelOpen || type > MsgChannelFailure) return false;

    if (r.u32() != local_id_ || channel_ == Channel::None || !r.ok()) {
      protocolError("unknown channel");
      return true;
    }
    if (channel_ == Channel::Opening) {
      if (type == MsgChannelOpenConfirmation) {
        setRemote(r);
      } else if (type == MsgChannelOpenFailure) {
        TINYSSH_LOGW("channel refused");
        channel_ = Channel::None;
      } else {
        protocolError("channel is not open");
      }
      return true;
    }
    switch (type) {
      case MsgChannelWindowAdjust: {
        uint32_t n = r.u32();
        if (n > 0xFFFFFFFFUL - tx_window_) {
          protocolError("window overflow");
        } else {
          tx_window_ += n;
        }
        break;
      }
      case MsgChannelData:
        onData(r.string());
        break;
      case MsgChannelExtendedData:  // the error output is merged with the output
        r.u32();
        onData(r.string(), skip_error_output_);
        break;
      case MsgChannelEof:
        eof_received_ = true;
        break;
      case MsgChannelClose:
        if (!close_sent_) sendClose();
        out_len_ = 0;
        channel_ = Channel::None;
        local_id_++;
        break;
      case MsgChannelRequest: {
        Bytes name = r.string();
        bool want_reply = r.boolean();
        if (!r.ok()) break;
        bool ok = onChannelRequest(name, r) && r.ok();
        if (want_reply && !close_sent_ && alive()) {
          begin(ok ? MsgChannelSuccess : MsgChannelFailure).u32(remote_id_);
          send();
        }
        break;
      }
      case MsgChannelSuccess:
      case MsgChannelFailure:
        onChannelReply(type == MsgChannelSuccess);
        break;
      default:
        protocolError("unexpected channel message");
    }
    return true;
  }

  bool skip_error_output_ = false;  ///< Ignores the error output of the command
  Channel channel_ = Channel::None;  ///< State of the channel
  uint32_t remote_id_ = 0;  ///< Channel number of the peer

 private:
  uint32_t maxRxPacket() const {
    // Leaves space for the header and the padding of a data message
    uint32_t limit = TINYSSH_MAX_PACKET_SIZE - 64;
    return TINYSSH_WINDOW_SIZE < limit ? (uint32_t)TINYSSH_WINDOW_SIZE : limit;
  }

  void resetChannel() {
    in_.clear();
    out_len_ = 0;
    rx_window_ = TINYSSH_WINDOW_SIZE;
    eof_received_ = eof_sent_ = close_sent_ = false;
  }

  void setRemote(PacketReader &r) {
    remote_id_ = r.u32();
    tx_window_ = r.u32();
    tx_max_packet_ = r.u32();
    if (!r.ok() || tx_max_packet_ == 0) {
      protocolError("invalid channel");
      return;
    }
    channel_ = Channel::Open;
  }

  void onOpen(PacketReader &r) {
    Bytes type = r.string();
    PacketReader rest = r;
    uint32_t sender = r.u32();
    r.u32();
    r.u32();
    if (!r.ok()) return;  // reported by the transport
    if (!type.equals("session") || channel_ != Channel::None || !allowChannel()) {
      begin(MsgChannelOpenFailure).u32(sender).u32(type.equals("session") ? 4 : 1)
          .string("channel refused").string("");
      send();
      return;
    }
    resetChannel();
    setRemote(rest);
    if (!alive()) return;
    begin(MsgChannelOpenConfirmation).u32(remote_id_).u32(local_id_).u32(rx_window_).u32(maxRxPacket());
    send();
    onChannelOpened();
  }

  void onData(Bytes data, bool skip = false) {
    if (data.len > rx_window_ || eof_received_) {
      protocolError("the peer ignores the window");
      return;
    }
    rx_window_ -= (uint32_t)data.len;
    if (skip) {
      growWindow();
    } else {
      in_.push(data.data, data.len);
    }
  }

  /** Allows the peer to send more after data was read. */
  void growWindow() {
    size_t free_space = TINYSSH_WINDOW_SIZE - in_.available() - rx_window_;
    if (free_space < TINYSSH_WINDOW_SIZE / 2 || inputEnded() || close_sent_) return;
    rx_window_ += (uint32_t)free_space;
    begin(MsgChannelWindowAdjust).u32(remote_id_).u32((uint32_t)free_space);
    send();
  }

  void sendClose() {
    begin(MsgChannelClose).u32(remote_id_);
    send();
    close_sent_ = true;
  }

  uint32_t checks_ = 0;      ///< Unanswered checks of keepAlive()
  uint32_t last_check_ = 0;
  uint32_t local_id_ = 0;
  uint32_t tx_window_ = 0;
  uint32_t tx_max_packet_ = 0;
  uint32_t rx_window_ = 0;
  bool eof_received_ = false;
  bool eof_sent_ = false;
  bool close_sent_ = false;
  RingBuffer<TINYSSH_WINDOW_SIZE> in_;
  uint8_t out_[TINYSSH_MAX_DATA_SIZE];
  size_t out_len_ = 0;
};

}  // namespace tinyssh
