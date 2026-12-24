/*
    Server.cs — the netcode dedicated server (netcode_server_t).

    The server has no state machine of its own beyond stopped/started — all other
    state is per-client (deliberate, mirrors the C library). Flat arrays and
    linear scans for client lookup and the encryption mapping search are also
    deliberate: netcode targets ~100 players, and an attacker controls the keys
    (source addresses), so a hash table could be driven into its worst case;
    linear is the hardened choice.

    Copyright © 2026 Más Bandwidth LLC. Licensed under AGPL-3.0 (see LICENSE).
*/

using System;
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Netcode
{
    internal enum ConnectTokenEntryState
    {
        Free = 0,
        Pending = 1,
        Consumed = 2,
    }

    internal sealed class ConnectTokenHistory
    {
        public const int MaxEntries = Protocol.MaxClients * 8;
        public const int Refused = -1;
        public const int Full = -2;

        private readonly ConnectTokenEntryState[] _state = new ConnectTokenEntryState[MaxEntries];
        private readonly double[] _time = new double[MaxEntries];
        private readonly ulong[] _expireTimestamp = new ulong[MaxEntries];
        private readonly byte[] _mac = new byte[MaxEntries * Protocol.MacBytes];
        private readonly byte[] _clientSalt = new byte[MaxEntries * Defines.ConnectSaltBytes];
        private readonly Address[] _address = new Address[MaxEntries];

        public ConnectTokenHistory() => Reset();

        public void Reset()
        {
            Array.Clear(_state);
            Array.Fill(_time, -1000.0);
            Array.Clear(_expireTimestamp);
            Array.Clear(_mac);
            CryptographicOperations.ZeroMemory(_clientSalt);
            Array.Clear(_address);
        }

        public int FindOrAdd(
            in Address address,
            ReadOnlySpan<byte> mac,
            ReadOnlySpan<byte> clientSalt,
            ulong expireTimestamp,
            ulong currentTimestamp,
            double time,
            int timeoutSeconds)
        {
            int matchingTokenIndex = -1;
            int freeTokenIndex = -1;

            for (int i = 0; i < MaxEntries; i++)
            {
                if (_state[i] != ConnectTokenEntryState.Free &&
                    CryptographicOperations.FixedTimeEquals(mac, _mac.AsSpan(i * Protocol.MacBytes, Protocol.MacBytes)))
                    matchingTokenIndex = i;

                // a token minted without expiry (negative expireSeconds, for development
                // and testing only, so its expire timestamp is ulong.MaxValue) never
                // satisfies this reclaim check, so its history entry is never reusable
                // during the server run
                if (freeTokenIndex == -1 &&
                    (_state[i] == ConnectTokenEntryState.Free || _expireTimestamp[i] <= currentTimestamp))
                    freeTokenIndex = i;
            }

            if (matchingTokenIndex == -1)
            {
                if (freeTokenIndex == -1)
                    return Full;

                _state[freeTokenIndex] = ConnectTokenEntryState.Pending;
                _time[freeTokenIndex] = time;
                _expireTimestamp[freeTokenIndex] = expireTimestamp;
                _address[freeTokenIndex] = address;
                mac.Slice(0, Protocol.MacBytes).CopyTo(_mac.AsSpan(freeTokenIndex * Protocol.MacBytes, Protocol.MacBytes));
                clientSalt.Slice(0, Defines.ConnectSaltBytes).CopyTo(_clientSalt.AsSpan(freeTokenIndex * Defines.ConnectSaltBytes, Defines.ConnectSaltBytes));
                return freeTokenIndex;
            }

            if (_state[matchingTokenIndex] == ConnectTokenEntryState.Pending &&
                _address[matchingTokenIndex].Equals(address) &&
                CryptographicOperations.FixedTimeEquals(clientSalt.Slice(0, Defines.ConnectSaltBytes), _clientSalt.AsSpan(matchingTokenIndex * Defines.ConnectSaltBytes, Defines.ConnectSaltBytes)) &&
                (timeoutSeconds <= 0 || _time[matchingTokenIndex] + timeoutSeconds >= time))
                return matchingTokenIndex;

            return Refused;
        }

        public bool Holds(int index, ReadOnlySpan<byte> mac)
        {
            return _state[index] != ConnectTokenEntryState.Free &&
                   CryptographicOperations.FixedTimeEquals(mac, _mac.AsSpan(index * Protocol.MacBytes, Protocol.MacBytes));
        }

        public void Consume(int index)
        {
            if ((uint)index >= MaxEntries)
                throw new ArgumentOutOfRangeException(nameof(index));
            _state[index] = ConnectTokenEntryState.Consumed;
        }
    }

    /// <summary>Why server creation failed (carried by NetcodeException.ErrorCode). Bind failures
    /// are reported separately because a port already in use is the common operational failure.</summary>
    public enum ServerCreateError
    {
        /// <summary>No error.</summary>
        None = 0,
        /// <summary>The public address failed to parse.</summary>
        ParseAddressFailed = 1,
        /// <summary>The second public address failed to parse.</summary>
        ParseAddress2Failed = 2,
        /// <summary>The IPv4 socket could not be created.</summary>
        CreateSocketIpv4Failed = 3,
        /// <summary>The IPv6 socket could not be created.</summary>
        CreateSocketIpv6Failed = 4,
        /// <summary>The IPv4 socket could not be bound (port likely in use).</summary>
        BindSocketIpv4Failed = 5,
        /// <summary>The IPv6 socket could not be bound (port likely in use).</summary>
        BindSocketIpv6Failed = 6,
        /// <summary>OverrideSendAndReceive was set without both override callbacks.</summary>
        MissingOverrideCallback = 8,
    }

    /// <summary>Why the client in a server slot was last disconnected. Recorded before the
    /// connect/disconnect callback fires so it can be queried from inside the callback.</summary>
    public enum DisconnectReason
    {
        /// <summary>Never disconnected (or the slot was reset).</summary>
        None = 0,
        /// <summary>The client stopped sending packets and timed out.</summary>
        TimedOut = 1,
        /// <summary>The client sent a disconnect packet.</summary>
        ClientDisconnect = 2,
        /// <summary>The server disconnected the client.</summary>
        ServerDisconnect = 3,
    }

    /// <summary>Server configuration. Mirrors netcode_server_config_t.</summary>
    public sealed class ServerConfig
    {
        /// <summary>64-bit value unique to this game/application. Must match the connect tokens.</summary>
        public ulong ProtocolId;
        /// <summary>The 32-byte private key shared between the backend and dedicated servers.
        /// Never embed a production key in a client.</summary>
        public byte[] PrivateKey = new byte[Protocol.KeyBytes];
        /// <summary>Route packets through a deterministic network simulator instead of sockets.</summary>
        public NetworkSimulator? Simulator;
        /// <summary>(clientIndex, connected). connected=true on connect, false on disconnect.</summary>
        public Action<int, bool>? OnClientConnectDisconnect;
        /// <summary>Called to deliver payloads sent to a loopback client slot.</summary>
        public SendLoopbackPacketDelegate? SendLoopbackPacket;
        /// <summary>When true, no sockets are created and SendPacketOverride/ReceivePacketOverride carry the traffic.</summary>
        public bool OverrideSendAndReceive;
        /// <summary>Outgoing packet hook (used when OverrideSendAndReceive is true).</summary>
        public SendPacketOverrideDelegate? SendPacketOverride;
        /// <summary>Incoming packet hook (used when OverrideSendAndReceive is true).</summary>
        public ReceivePacketOverrideDelegate? ReceivePacketOverride;
        /// <summary>The longest lifetime, in seconds, of connect tokens issued by the backend. Values at or below zero use the default.</summary>
        public int MaxConnectTokenLifetime = Protocol.DefaultMaxConnectTokenLifetime;
        /// <summary>Tag outgoing packets DSCP EF (low latency). Off by default; no-op on Windows.</summary>
        public bool EnablePacketTagging;
    }

    /// <summary>
    /// The netcode dedicated server. Non-blocking, update-loop driven: create it,
    /// call Start(maxClients), then call Update(time) every frame and poll
    /// per-client state / ReceivePacket.
    /// </summary>
    public sealed class Server : IDisposable
    {
        internal const uint FlagIgnoreConnectionRequestPackets = 1;
        internal const uint FlagIgnoreConnectionResponsePackets = 1 << 1;

        private static readonly bool[] AllowedPackets = BuildAllowedPackets();

        private static bool[] BuildAllowedPackets()
        {
            var allowed = new bool[PacketType.NumPackets];
            allowed[PacketType.ConnectionRequest] = true;
            allowed[PacketType.ConnectionResponse] = true;
            allowed[PacketType.ConnectionKeepAlive] = true;
            allowed[PacketType.ConnectionPayload] = true;
            allowed[PacketType.ConnectionDisconnect] = true;
            return allowed;
        }

        private readonly ServerConfig _config;
        private readonly byte[] _privateKey = new byte[Protocol.KeyBytes];
        private NetcodeSocket? _socketIpv4;
        private NetcodeSocket? _socketIpv6;
        private Address _address;
        private Address _address2;
        // Test seam: tests set FlagIgnoreConnectionRequestPackets or
        // FlagIgnoreConnectionResponsePackets to drive the client's timeout paths.
        internal uint Flags;
        private double _time;
        private bool _running;
        private int _maxClients;
        private int _numConnectedClients;
        private ulong _globalSequence;
        private ulong _challengeSequence;
        private readonly int _maxConnectTokenLifetime;
        private ulong _minConnectTokenExpireTimestamp;
        private readonly byte[] _challengeKey = new byte[Protocol.KeyBytes];
        private readonly bool[] _clientConnected = new bool[Protocol.MaxClients];
        private readonly int[] _clientTimeout = new int[Protocol.MaxClients];
        private readonly bool[] _clientLoopback = new bool[Protocol.MaxClients];
        private readonly bool[] _clientConfirmed = new bool[Protocol.MaxClients];
        private readonly DisconnectReason[] _clientDisconnectReason = new DisconnectReason[Protocol.MaxClients];
        private readonly int[] _clientEncryptionIndex = new int[Protocol.MaxClients];
        private readonly ulong[] _clientId = new ulong[Protocol.MaxClients];
        private readonly ulong[] _clientSequence = new ulong[Protocol.MaxClients];
        private readonly double[] _clientLastPacketSendTime = new double[Protocol.MaxClients];
        private readonly double[] _clientLastPacketReceiveTime = new double[Protocol.MaxClients];
        private readonly byte[] _clientUserData = new byte[Protocol.MaxClients * Protocol.UserDataBytes];
        private readonly ReplayProtection[] _clientReplayProtection = new ReplayProtection[Protocol.MaxClients];
        private readonly PacketQueue[] _clientPacketQueue = new PacketQueue[Protocol.MaxClients];
        private readonly Address[] _clientAddress = new Address[Protocol.MaxClients];

        // connect token single-use history. the find-or-add scan is constant time
        // worst case on purpose: timing must not leak whether a token was seen.
        private readonly ConnectTokenHistory _connectTokenHistory = new ConnectTokenHistory();

        private readonly EncryptionManager _encryptionManager = new EncryptionManager();

        private readonly byte[] _receiveBuffer = new byte[Defines.MaxPacketBytes];
        private readonly byte[] _sendBuffer = new byte[Defines.MaxPacketBytes];
        private readonly NetworkSimulator.ReceiveHandler _simulatorReceiveHandler;
        private ulong _simulatorReceiveTimestamp;
        private bool _disposed;

        /// <summary>Create a server listening on <paramref name="serverAddress"/> (the public address clients connect to).</summary>
        public Server(string serverAddress, ServerConfig config, double time = 0.0)
            : this(serverAddress, null, config, time)
        {
        }

        /// <summary>
        /// Create a server. Dual form listens on one IPv4 and one IPv6 address.
        /// Mirrors netcode_server_create_dual; throws NetcodeException (with a
        /// ServerCreateError code) where the C library returns NULL.
        /// </summary>
        public Server(string serverAddress1, string? serverAddress2, ServerConfig config, double time)
        {
            ArgumentNullException.ThrowIfNull(config);
            if (config.PrivateKey == null || config.PrivateKey.Length != Protocol.KeyBytes)
                throw new ArgumentException($"config.PrivateKey must be {Protocol.KeyBytes} bytes", nameof(config));

            _config = new ServerConfig
            {
                ProtocolId = config.ProtocolId,
                PrivateKey = (byte[])config.PrivateKey.Clone(),
                Simulator = config.Simulator,
                OnClientConnectDisconnect = config.OnClientConnectDisconnect,
                SendLoopbackPacket = config.SendLoopbackPacket,
                OverrideSendAndReceive = config.OverrideSendAndReceive,
                SendPacketOverride = config.SendPacketOverride,
                ReceivePacketOverride = config.ReceivePacketOverride,
                MaxConnectTokenLifetime = config.MaxConnectTokenLifetime,
                EnablePacketTagging = config.EnablePacketTagging,
            };
            _maxConnectTokenLifetime = _config.MaxConnectTokenLifetime > 0
                ? _config.MaxConnectTokenLifetime
                : Protocol.DefaultMaxConnectTokenLifetime;
            _config.PrivateKey.CopyTo(_privateKey.AsSpan());
            _simulatorReceiveHandler = ProcessPacketFromSimulator;

            // the overrides are called on the update path with no null check. a missing one is a
            // configuration error, refused here rather than dereferenced on the first update.
            if (_config.OverrideSendAndReceive && (_config.SendPacketOverride == null || _config.ReceivePacketOverride == null))
            {
                NetcodeLog.Error("error: override_send_and_receive requires both send_packet_override and receive_packet_override\n");
                throw new NetcodeException("override_send_and_receive requires both send_packet_override and receive_packet_override", (int)ServerCreateError.MissingOverrideCallback);
            }

            if (!Address.TryParse(serverAddress1, out Address address1))
            {
                NetcodeLog.Error("error: failed to parse server public address\n");
                throw new NetcodeException("failed to parse server public address", (int)ServerCreateError.ParseAddressFailed);
            }

            Address address2 = default;
            if (serverAddress2 != null && !Address.TryParse(serverAddress2, out address2))
            {
                NetcodeLog.Error("error: failed to parse server public address2\n");
                throw new NetcodeException("failed to parse server public address2", (int)ServerCreateError.ParseAddress2Failed);
            }

            if (address1.Type == AddressType.IPv4 || address2.Type == AddressType.IPv4)
            {
                Address bind = default;
                bind.Type = AddressType.IPv4;
                bind.Port = address1.Type == AddressType.IPv4 ? address1.Port : address2.Port;
                _socketIpv4 = CreateSocket(in bind);
            }

            if (address1.Type == AddressType.IPv6 || address2.Type == AddressType.IPv6)
            {
                Address bind = default;
                bind.Type = AddressType.IPv6;
                bind.Port = address1.Type == AddressType.IPv6 ? address1.Port : address2.Port;
                try
                {
                    _socketIpv6 = CreateSocket(in bind);
                }
                catch
                {
                    _socketIpv4?.Dispose();
                    throw;
                }
            }

            if (config.Simulator == null)
                NetcodeLog.Info($"server listening on {serverAddress1}\n");
            else
                NetcodeLog.Info($"server listening on {serverAddress1} (network simulator)\n");

            _address = address1;
            _address2 = address2;
            _time = time;
            _globalSequence = 1UL << 63;

            for (int i = 0; i < Protocol.MaxClients; i++)
            {
                _clientEncryptionIndex[i] = -1;
                _clientReplayProtection[i] = new ReplayProtection();
                _clientPacketQueue[i] = new PacketQueue();
            }

            ConnectTokenEntriesReset();
        }

        private NetcodeSocket? CreateSocket(in Address bind)
        {
            if (_config.Simulator != null || _config.OverrideSendAndReceive)
                return null;

            NetcodeSocket.CreateError error = NetcodeSocket.Create(in bind, Defines.SocketSndbufSize, Defines.SocketRcvbufSize, _config.EnablePacketTagging, out NetcodeSocket? socket);

            if (error == NetcodeSocket.CreateError.None)
                return socket;

            // report bind failures separately: a port already in use is the common
            // operational failure for dedicated servers
            ServerCreateError createError;
            if (error == NetcodeSocket.CreateError.BindFailed)
            {
                createError = bind.Type == AddressType.IPv6
                    ? ServerCreateError.BindSocketIpv6Failed
                    : ServerCreateError.BindSocketIpv4Failed;
            }
            else
            {
                createError = bind.Type == AddressType.IPv6
                    ? ServerCreateError.CreateSocketIpv6Failed
                    : ServerCreateError.CreateSocketIpv4Failed;
            }
            throw new NetcodeException($"failed to create server socket ({error})", (int)createError);
        }

        /// <summary>True between Start and Stop.</summary>
        public bool Running => _running;
        /// <summary>The number of client slots (0 when stopped).</summary>
        public int MaxClients => _maxClients;
        /// <summary>How many clients are currently connected.</summary>
        public int NumConnectedClients => _numConnectedClients;
        /// <summary>The time passed to the most recent Update.</summary>
        public double Time => _time;

        // for tests: the nonce-space invariant (global sequence re-seeded to 2^63 on every start)
        internal ulong GlobalSequence
        {
            get => _globalSequence;
            set => _globalSequence = value;
        }

        /// <summary>The port the server socket is bound to.</summary>
        public ushort Port =>
            _address.Type == AddressType.IPv4
                ? (_socketIpv4 != null ? _socketIpv4.Address.Port : _address.Port)
                : (_socketIpv6 != null ? _socketIpv6.Address.Port : _address.Port);

        /// <summary>Start the server with maxClients slots (1..Protocol.MaxClients). Logs and returns on out-of-range values.</summary>
        public void Start(int maxClients)
        {
            // the per-client arrays are sized MaxClients; an out of range value must not get through
            if (maxClients <= 0 || maxClients > Protocol.MaxClients)
            {
                NetcodeLog.Error($"error: max clients must be in [1,{Protocol.MaxClients}], got {maxClients}\n");
                return;
            }

            if (_running)
                Stop();

            NetcodeLog.Info($"server started with {maxClients} client slots\n");

            _running = true;
            _maxClients = maxClients;
            _numConnectedClients = 0;
            _challengeSequence = 0;
            Rng.GenerateKey(_challengeKey);

            // a token minted without expiry (expireTimestamp == ulong.MaxValue, for
            // development and testing only) always passes this floor, so a token created
            // with a negative expireSeconds stays valid across restarts while the private
            // key and protocol id are unchanged
            _minConnectTokenExpireTimestamp = UnixTime.Now() + (ulong)_maxConnectTokenLifetime;

            // global packets (challenge, denied) encrypt with the same per-token server to
            // client keys as per-client packets, whose sequences start at zero, so the global
            // sequence lives in the top half of the sequence space to keep AEAD nonces
            // disjoint under a shared key. Stop() zeroes it, so it must be re-seeded on
            // every start — otherwise a stopped and restarted server would reuse nonces.
            _globalSequence = 1UL << 63;

            for (int i = 0; i < _maxClients; i++)
                _clientPacketQueue[i].Clear();

            for (int i = 0; i < Protocol.MaxClients; i++)
                _clientDisconnectReason[i] = DisconnectReason.None;
        }

        /// <summary>Stop the server, disconnecting every client.</summary>
        public void Stop()
        {
            if (!_running)
                return;

            DisconnectAllClients();

            // loopback clients are not disconnected above, but they must not survive a server stop
            for (int i = 0; i < _maxClients; i++)
            {
                if (_clientConnected[i] && _clientLoopback[i])
                    DisconnectLoopbackClient(i);
            }

            _running = false;
            _maxClients = 0;
            _numConnectedClients = 0;

            _globalSequence = 0;
            _challengeSequence = 0;
            _minConnectTokenExpireTimestamp = 0;
            Array.Clear(_challengeKey);

            ConnectTokenEntriesReset();

            _encryptionManager.Reset();

            NetcodeLog.Info("server stopped\n");
        }

        // --------------------------------------------------------------
        // connect token single-use history
        // --------------------------------------------------------------

        private void ConnectTokenEntriesReset()
        {
            _connectTokenHistory.Reset();
        }

        private int ConnectTokenEntriesFindOrAdd(
            in Address address,
            ReadOnlySpan<byte> mac,
            ReadOnlySpan<byte> clientSalt,
            ulong expireTimestamp,
            ulong currentTimestamp,
            double time,
            int timeoutSeconds)
        {
            return _connectTokenHistory.FindOrAdd(in address, mac, clientSalt, expireTimestamp, currentTimestamp, time, timeoutSeconds);
        }

        // --------------------------------------------------------------
        // client lookup (flat linear scans — deliberate; see header comment)
        // --------------------------------------------------------------

        private int FindClientIndexById(ulong clientId)
        {
            for (int i = 0; i < _maxClients; i++)
            {
                if (_clientConnected[i] && _clientId[i] == clientId)
                    return i;
            }
            return -1;
        }

        private int FindClientIndexByAddress(in Address address)
        {
            for (int i = 0; i < _maxClients; i++)
            {
                if (_clientConnected[i] && _clientAddress[i].Equals(address))
                    return i;
            }
            return -1;
        }

        private int FindFreeClientIndex()
        {
            for (int i = 0; i < _maxClients; i++)
            {
                if (!_clientConnected[i])
                    return i;
            }
            return -1;
        }

        // --------------------------------------------------------------
        // sending
        // --------------------------------------------------------------

        private void SendGlobalPacket(int packetType, ReadOnlySpan<byte> packetData, in Address to, ReadOnlySpan<byte> packetKey, ReadOnlySpan<byte> serverNonce)
        {
            int packetBytes = PacketIO.WriteEncryptedPacket(_sendBuffer, packetType, packetData, _globalSequence, packetKey, _config.ProtocolId, serverNonce);

            SendDispatch.SendPacketToAddress(
                _config.Simulator,
                _config.OverrideSendAndReceive ? _config.SendPacketOverride : null,
                _socketIpv4,
                _socketIpv6,
                in _address,
                in to,
                _sendBuffer.AsSpan(0, packetBytes));

            _globalSequence++;
        }

        private void SendClientPacket(int packetType, ReadOnlySpan<byte> packetData, int clientIndex)
        {
            if (!_encryptionManager.Touch(_clientEncryptionIndex[clientIndex], in _clientAddress[clientIndex], _time))
            {
                NetcodeLog.Error($"error: encryption mapping is out of date for client {clientIndex}\n");
                return;
            }

            ReadOnlySpan<byte> packetKey = _encryptionManager.GetSendKey(_clientEncryptionIndex[clientIndex]);

            int packetBytes = PacketIO.WriteEncryptedPacket(_sendBuffer, packetType, packetData, _clientSequence[clientIndex], packetKey, _config.ProtocolId);

            SendDispatch.SendPacketToAddress(
                _config.Simulator,
                _config.OverrideSendAndReceive ? _config.SendPacketOverride : null,
                _socketIpv4,
                _socketIpv6,
                in _address,
                in _clientAddress[clientIndex],
                _sendBuffer.AsSpan(0, packetBytes));

            _clientSequence[clientIndex]++;

            _clientLastPacketSendTime[clientIndex] = _time;
        }

        private void SendKeepAlive(int clientIndex)
        {
            Span<byte> data = stackalloc byte[8];
            BinaryPrimitives.WriteUInt32LittleEndian(data.Slice(0, 4), (uint)clientIndex);
            BinaryPrimitives.WriteUInt32LittleEndian(data.Slice(4, 4), (uint)_maxClients);
            SendClientPacket(PacketType.ConnectionKeepAlive, data, clientIndex);
        }

        // --------------------------------------------------------------
        // client slots
        // --------------------------------------------------------------

        private void ResetClientSlot(int clientIndex)
        {
            _clientPacketQueue[clientIndex].Clear();

            _clientConnected[clientIndex] = false;
            _clientLoopback[clientIndex] = false;
            _clientConfirmed[clientIndex] = false;
            _clientId[clientIndex] = 0;
            _clientSequence[clientIndex] = 0;
            _clientLastPacketSendTime[clientIndex] = 0.0;
            _clientLastPacketReceiveTime[clientIndex] = 0.0;
            _clientAddress[clientIndex] = default;
            _clientEncryptionIndex[clientIndex] = -1;
            _clientUserData.AsSpan(clientIndex * Protocol.UserDataBytes, Protocol.UserDataBytes).Clear();
        }

        private void DisconnectClientInternal(int clientIndex, bool sendDisconnectPackets, DisconnectReason disconnectReason)
        {
            NetcodeLog.Info($"server disconnected client {clientIndex}\n");

            // record why before the callback fires, so the reason can be queried from inside it
            _clientDisconnectReason[clientIndex] = disconnectReason;

            if (sendDisconnectPackets)
            {
                NetcodeLog.Debug($"server sent disconnect packets to client {clientIndex}\n");

                for (int i = 0; i < Defines.NumDisconnectPackets; i++)
                {
                    if (NetcodeLog.Enabled(LogLevel.Debug))
                        NetcodeLog.Debug($"server sent disconnect packet {i}\n");

                    SendClientPacket(PacketType.ConnectionDisconnect, ReadOnlySpan<byte>.Empty, clientIndex);
                }
            }

            _clientReplayProtection[clientIndex].Reset();

            _encryptionManager.ClientIndex[_clientEncryptionIndex[clientIndex]] = -1;

            _encryptionManager.RemoveEncryptionMapping(in _clientAddress[clientIndex], _time);

            // mark the slot disconnected and count it out before the callback, so a re-entrant
            // disconnect or stop is a no-op for this slot. the rest of the slot stays readable
            // from inside the callback until the reset below.
            _clientConnected[clientIndex] = false;
            _numConnectedClients--;

            _config.OnClientConnectDisconnect?.Invoke(clientIndex, false);

            ResetClientSlot(clientIndex);
        }

        /// <summary>Disconnect one client, sending redundant disconnect packets.</summary>
        public void DisconnectClient(int clientIndex)
        {
            if (!_running)
                return;

            if (clientIndex < 0 || clientIndex >= _maxClients)
                return;

            if (!_clientConnected[clientIndex])
                return;

            if (_clientLoopback[clientIndex])
                return;

            DisconnectClientInternal(clientIndex, sendDisconnectPackets: true, DisconnectReason.ServerDisconnect);
        }

        /// <summary>Disconnect every connected (non-loopback) client.</summary>
        public void DisconnectAllClients()
        {
            if (!_running)
                return;

            for (int i = 0; i < _maxClients; i++)
            {
                if (_clientConnected[i] && !_clientLoopback[i])
                    DisconnectClientInternal(i, sendDisconnectPackets: true, DisconnectReason.ServerDisconnect);
            }
        }

        private void ConnectClient(int clientIndex, in Address address, ulong clientId, int encryptionIndex, int timeoutSeconds, ReadOnlySpan<byte> userData)
        {
            _numConnectedClients++;

            _encryptionManager.SetExpireTime(encryptionIndex, -1.0);

            _encryptionManager.ClientIndex[encryptionIndex] = clientIndex;

            _clientConnected[clientIndex] = true;
            _clientTimeout[clientIndex] = timeoutSeconds;
            _clientEncryptionIndex[clientIndex] = encryptionIndex;
            _clientId[clientIndex] = clientId;
            _clientSequence[clientIndex] = 0;
            _clientAddress[clientIndex] = address;
            _clientDisconnectReason[clientIndex] = DisconnectReason.None;

            _clientLastPacketSendTime[clientIndex] = _time;
            _clientLastPacketReceiveTime[clientIndex] = _time;
            userData.CopyTo(_clientUserData.AsSpan(clientIndex * Protocol.UserDataBytes, Protocol.UserDataBytes));

            // the history slot may have been reclaimed by another token after this one expired,
            // so consume it only while it still holds this token's mac
            int connectTokenEntryIndex = _encryptionManager.GetConnectTokenEntryIndex(encryptionIndex);
            if (connectTokenEntryIndex >= 0 &&
                _connectTokenHistory.Holds(connectTokenEntryIndex, _encryptionManager.GetConnectTokenMac(encryptionIndex)))
                _connectTokenHistory.Consume(connectTokenEntryIndex);

            if (NetcodeLog.Enabled(LogLevel.Info))
                NetcodeLog.Info($"server accepted client {address} {clientId:x16} in slot {clientIndex}\n");

            SendKeepAlive(clientIndex);

            _config.OnClientConnectDisconnect?.Invoke(clientIndex, true);
        }

        // --------------------------------------------------------------
        // packet processing
        // --------------------------------------------------------------

        private void ProcessConnectionRequestPacket(in Address from, Span<byte> decryptedToken, ReadOnlySpan<byte> clientSalt, ulong connectTokenExpireTimestamp, ulong currentTimestamp)
        {
            var connectTokenPrivate = new ConnectTokenPrivate();
            try
            {
                if (!connectTokenPrivate.Read(decryptedToken))
                {
                    NetcodeLog.Debug("server ignored connection request. failed to read connect token\n");
                    return;
                }

                bool foundServerAddress = false;
                for (int i = 0; i < connectTokenPrivate.NumServerAddresses; i++)
                {
                    if (_address.Equals(connectTokenPrivate.ServerAddresses[i]))
                        foundServerAddress = true;
                    if (_address2.Type != AddressType.None && _address2.Equals(connectTokenPrivate.ServerAddresses[i]))
                        foundServerAddress = true;
                }
                if (!foundServerAddress)
                {
                    NetcodeLog.Debug("server ignored connection request. server address not in connect token whitelist\n");
                    return;
                }

                if (FindClientIndexByAddress(in from) != -1)
                {
                    NetcodeLog.Debug("server ignored connection request. a client with this address is already connected\n");
                    return;
                }

                if (FindClientIndexById(connectTokenPrivate.ClientId) != -1)
                {
                    NetcodeLog.Debug("server ignored connection request. a client with this id is already connected\n");
                    return;
                }

                // the private token's HMAC survives in-place decryption in the last 16 bytes
                ReadOnlySpan<byte> connectTokenMac = decryptedToken.Slice(Defines.ConnectTokenPrivateBytes - Protocol.MacBytes, Protocol.MacBytes);
                int connectTokenEntryIndex = ConnectTokenEntriesFindOrAdd(
                        in from,
                        connectTokenMac,
                        clientSalt,
                        connectTokenExpireTimestamp,
                        currentTimestamp,
                        _time,
                        connectTokenPrivate.TimeoutSeconds);
                if (connectTokenEntryIndex == ConnectTokenHistory.Full)
                {
                    NetcodeLog.Debug("server ignored connection request. connect token history is full\n");
                    return;
                }
                if (connectTokenEntryIndex == ConnectTokenHistory.Refused)
                {
                    NetcodeLog.Debug("server ignored connection request. connect token has already been used\n");
                    return;
                }

                if (_numConnectedClients == _maxClients)
                {
                    NetcodeLog.Debug("server denied connection request. server is full\n");
                    Span<byte> deniedServerNonce = stackalloc byte[Defines.ServerNonceBytes];
                    Span<byte> deniedSendKey = stackalloc byte[Protocol.KeyBytes];
                    Rng.Fill(deniedServerNonce);
                    Aead.DerivePacketKey(deniedSendKey, connectTokenPrivate.ServerToClientKey, clientSalt, deniedServerNonce);
                    SendGlobalPacket(PacketType.ConnectionDenied, ReadOnlySpan<byte>.Empty, in from, deniedSendKey, deniedServerNonce);
                    CryptographicOperations.ZeroMemory(deniedServerNonce);
                    CryptographicOperations.ZeroMemory(deniedSendKey);
                    return;
                }

                ulong tokenLifetime = connectTokenExpireTimestamp == ulong.MaxValue
                    ? (ulong)_maxConnectTokenLifetime
                    : connectTokenExpireTimestamp - currentTimestamp;

                double expireTime = connectTokenPrivate.TimeoutSeconds >= 0
                    ? _time + connectTokenPrivate.TimeoutSeconds
                    : _time + (double)tokenLifetime;

                int encryptionIndex = _encryptionManager.FindEncryptionMapping(in from, _time);

                if (encryptionIndex >= 0 &&
                    _encryptionManager.ClientIndex[encryptionIndex] == -1 &&
                    CryptographicOperations.FixedTimeEquals(_encryptionManager.GetConnectTokenMac(encryptionIndex), connectTokenMac) &&
                    CryptographicOperations.FixedTimeEquals(_encryptionManager.GetClientSalt(encryptionIndex), clientSalt))
                {
                    _encryptionManager.SetExpireTime(encryptionIndex, expireTime);
                }
                else
                {
                    Span<byte> serverNonce = stackalloc byte[Defines.ServerNonceBytes];
                    Span<byte> sendKey = stackalloc byte[Protocol.KeyBytes];
                    Span<byte> receiveKey = stackalloc byte[Protocol.KeyBytes];

                    Rng.Fill(serverNonce);
                    Aead.DerivePacketKey(sendKey, connectTokenPrivate.ServerToClientKey, clientSalt, serverNonce);
                    Aead.DerivePacketKey(receiveKey, connectTokenPrivate.ClientToServerKey, clientSalt, serverNonce);

                    bool added = _encryptionManager.AddEncryptionMapping(
                        in from,
                        sendKey,
                        receiveKey,
                        _time,
                        expireTime,
                        connectTokenPrivate.TimeoutSeconds,
                        connectTokenEntryIndex,
                        connectTokenMac,
                        clientSalt,
                        serverNonce);

                    CryptographicOperations.ZeroMemory(serverNonce);
                    CryptographicOperations.ZeroMemory(sendKey);
                    CryptographicOperations.ZeroMemory(receiveKey);

                    if (!added)
                    {
                        NetcodeLog.Debug("server ignored connection request. failed to add encryption mapping\n");
                        return;
                    }

                    encryptionIndex = _encryptionManager.FindEncryptionMapping(in from, _time);
                }

                ReadOnlySpan<byte> mappingSendKey = _encryptionManager.GetSendKey(encryptionIndex);
                ReadOnlySpan<byte> mappingServerNonce = _encryptionManager.GetServerNonce(encryptionIndex);
                if (mappingSendKey.Length == 0 || mappingServerNonce.Length == 0)
                    return;

                Span<byte> challengePacketData = stackalloc byte[8 + Defines.ChallengeTokenBytes];
                BinaryPrimitives.WriteUInt64LittleEndian(challengePacketData.Slice(0, 8), _challengeSequence);

                Span<byte> challengeTokenBuffer = challengePacketData.Slice(8, Defines.ChallengeTokenBytes);
                {
                    var challengeToken = new ChallengeToken();
                    challengeToken.ClientId = connectTokenPrivate.ClientId;
                    connectTokenPrivate.UserData.AsSpan().CopyTo(challengeToken.UserData);
                    challengeToken.Write(challengeTokenBuffer);
                }
                ChallengeToken.Encrypt(challengeTokenBuffer, _challengeSequence, connectTokenMac, _challengeKey);

                _challengeSequence++;

                NetcodeLog.Debug("server sent connection challenge packet\n");

                SendGlobalPacket(PacketType.ConnectionChallenge, challengePacketData, in from, mappingSendKey, mappingServerNonce);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(connectTokenPrivate.ClientToServerKey);
                CryptographicOperations.ZeroMemory(connectTokenPrivate.ServerToClientKey);
                CryptographicOperations.ZeroMemory(connectTokenPrivate.UserData);
            }
        }

        private void ProcessConnectionResponsePacket(in Address from, Span<byte> packetData, int encryptionIndex)
        {
            // the challenge must belong to the connect token this encryption mapping was added for

            if (_encryptionManager.GetConnectTokenEntryIndex(encryptionIndex) < 0)
            {
                NetcodeLog.Debug("server ignored connection response. no connect token for this encryption mapping\n");
                return;
            }

            ReadOnlySpan<byte> connectTokenMac = _encryptionManager.GetConnectTokenMac(encryptionIndex);

            ulong challengeTokenSequence = BinaryPrimitives.ReadUInt64LittleEndian(packetData.Slice(0, 8));
            Span<byte> challengeTokenBuffer = packetData.Slice(8, Defines.ChallengeTokenBytes);

            if (!ChallengeToken.Decrypt(challengeTokenBuffer, challengeTokenSequence, connectTokenMac, _challengeKey))
            {
                NetcodeLog.Debug("server ignored connection response. failed to decrypt challenge token\n");
                return;
            }

            var challengeToken = new ChallengeToken();
            if (!challengeToken.Read(challengeTokenBuffer))
            {
                NetcodeLog.Debug("server ignored connection response. failed to read challenge token\n");
                return;
            }

            ulong challengeClientId = challengeToken.ClientId;
            ReadOnlySpan<byte> challengeUserData = challengeToken.UserData;

            ReadOnlySpan<byte> packetSendKey = _encryptionManager.GetSendKey(encryptionIndex);

            if (packetSendKey.Length == 0)
            {
                NetcodeLog.Debug("server ignored connection response. no packet send key\n");
                return;
            }

            if (FindClientIndexByAddress(in from) != -1)
            {
                NetcodeLog.Debug("server ignored connection response. a client with this address is already connected\n");
                return;
            }

            if (FindClientIndexById(challengeClientId) != -1)
            {
                NetcodeLog.Debug("server ignored connection response. a client with this id is already connected\n");
                return;
            }

            if (_numConnectedClients == _maxClients)
            {
                NetcodeLog.Debug("server denied connection response. server is full\n");
                ReadOnlySpan<byte> serverNonce = _encryptionManager.GetServerNonce(encryptionIndex);
                if (serverNonce.Length == 0)
                    return;
                SendGlobalPacket(PacketType.ConnectionDenied, ReadOnlySpan<byte>.Empty, in from, packetSendKey, serverNonce);
                return;
            }

            int clientIndex = FindFreeClientIndex();

            int timeoutSeconds = _encryptionManager.GetTimeout(encryptionIndex);

            ConnectClient(clientIndex, in from, challengeClientId, encryptionIndex, timeoutSeconds, challengeUserData);
        }

        private void ProcessPacketInternal(in Address from, in ReadPacketResult packet, Span<byte> buffer, int encryptionIndex, int clientIndex, ulong currentTimestamp)
        {
            switch (packet.Type)
            {
                case PacketType.ConnectionRequest:
                {
                    try
                    {
                        if ((Flags & FlagIgnoreConnectionRequestPackets) == 0)
                        {
                            if (NetcodeLog.Enabled(LogLevel.Debug))
                                NetcodeLog.Debug($"server received connection request from {from}\n");
                            ProcessConnectionRequestPacket(
                                in from,
                                buffer.Slice(packet.DataOffset, packet.DataLength),
                                buffer.Slice(packet.NonceOffset, Defines.ConnectSaltBytes),
                                packet.ConnectTokenExpireTimestamp,
                                currentTimestamp);
                        }
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(buffer.Slice(packet.DataOffset, packet.DataLength));
                        CryptographicOperations.ZeroMemory(buffer.Slice(packet.NonceOffset, Defines.ConnectSaltBytes));
                    }
                }
                break;

                case PacketType.ConnectionResponse:
                {
                    if ((Flags & FlagIgnoreConnectionResponsePackets) == 0)
                    {
                        if (NetcodeLog.Enabled(LogLevel.Debug))
                            NetcodeLog.Debug($"server received connection response from {from}\n");
                        ProcessConnectionResponsePacket(in from, buffer.Slice(packet.DataOffset, packet.DataLength), encryptionIndex);
                    }
                }
                break;

                case PacketType.ConnectionKeepAlive:
                {
                    if (clientIndex != -1)
                    {
                        if (NetcodeLog.Enabled(LogLevel.Debug))
                            NetcodeLog.Debug($"server received connection keep alive packet from client {clientIndex}\n");
                        _clientLastPacketReceiveTime[clientIndex] = _time;
                        if (!_clientConfirmed[clientIndex])
                        {
                            if (NetcodeLog.Enabled(LogLevel.Debug))
                                NetcodeLog.Debug($"server confirmed connection with client {clientIndex}\n");
                            _clientConfirmed[clientIndex] = true;
                        }
                    }
                }
                break;

                case PacketType.ConnectionPayload:
                {
                    if (clientIndex != -1)
                    {
                        if (NetcodeLog.Enabled(LogLevel.Debug))
                            NetcodeLog.Debug($"server received connection payload packet from client {clientIndex}\n");
                        _clientLastPacketReceiveTime[clientIndex] = _time;
                        if (!_clientConfirmed[clientIndex])
                        {
                            if (NetcodeLog.Enabled(LogLevel.Debug))
                                NetcodeLog.Debug($"server confirmed connection with client {clientIndex}\n");
                            _clientConfirmed[clientIndex] = true;
                        }
                        _clientPacketQueue[clientIndex].Push(buffer.Slice(packet.DataOffset, packet.DataLength), packet.Sequence);
                    }
                }
                break;

                case PacketType.ConnectionDisconnect:
                {
                    if (clientIndex != -1)
                    {
                        if (NetcodeLog.Enabled(LogLevel.Debug))
                            NetcodeLog.Debug($"server received disconnect packet from client {clientIndex}\n");
                        DisconnectClientInternal(clientIndex, sendDisconnectPackets: false, DisconnectReason.ClientDisconnect);
                    }
                    else if (encryptionIndex != -1)
                    {
                        if (NetcodeLog.Enabled(LogLevel.Debug))
                            NetcodeLog.Debug($"server received disconnect packet from {from} before connection completed\n");
                        int connectTokenEntryIndex = _encryptionManager.GetConnectTokenEntryIndex(encryptionIndex);
                        if (connectTokenEntryIndex >= 0 &&
                            _connectTokenHistory.Holds(connectTokenEntryIndex, _encryptionManager.GetConnectTokenMac(encryptionIndex)))
                        {
                            _connectTokenHistory.Consume(connectTokenEntryIndex);
                        }
                        _encryptionManager.RemoveEncryptionMapping(in from, _time);
                    }
                }
                break;

                default:
                    break;
            }
        }

        private void ReadAndProcessPacket(in Address from, Span<byte> packetData, ulong currentTimestamp)
        {
            if (!_running)
                return;

            if (packetData.Length <= 1)
                return;

            int encryptionIndex;
            int clientIndex = FindClientIndexByAddress(in from);
            if (clientIndex != -1)
            {
                encryptionIndex = _clientEncryptionIndex[clientIndex];
            }
            else
            {
                encryptionIndex = _encryptionManager.FindEncryptionMapping(in from, _time);
            }

            ReadOnlySpan<byte> readPacketKey = _encryptionManager.GetReceiveKey(encryptionIndex);

            if (readPacketKey.Length == 0 && packetData[0] != 0)
            {
                if (NetcodeLog.Enabled(LogLevel.Debug))
                    NetcodeLog.Debug($"server could not process packet because no encryption mapping exists for {from}\n");
                return;
            }

            ReadPacketResult packet = PacketIO.ReadPacket(
                packetData,
                hasReadPacketKey: readPacketKey.Length != 0,
                readPacketKey,
                _config.ProtocolId,
                currentTimestamp,
                hasPrivateKey: true,
                _privateKey,
                AllowedPackets,
                clientIndex != -1 ? _clientReplayProtection[clientIndex] : null,
                _minConnectTokenExpireTimestamp);

            if (packet.Type < 0)
                return;

            ProcessPacketInternal(in from, in packet, packetData, encryptionIndex, clientIndex, currentTimestamp);
        }

        /// <summary>
        /// Process a raw packet received for this server from an external socket
        /// architecture. Mirrors netcode_server_process_packet.
        /// </summary>
        public void ProcessPacket(in Address from, Span<byte> packetData)
        {
            ulong currentTimestamp = UnixTime.Now();
            ReadAndProcessPacket(in from, packetData, currentTimestamp);
        }

        private void ProcessPacketFromSimulator(in Address from, ReadOnlySpan<byte> packetData)
        {
            Span<byte> buffer = _receiveBuffer.AsSpan(0, packetData.Length);
            packetData.CopyTo(buffer);
            ReadAndProcessPacket(in from, buffer, _simulatorReceiveTimestamp);
        }

        private void ReceivePackets()
        {
            ulong currentTimestamp = UnixTime.Now();

            if (_config.Simulator == null)
            {
                // up to a limit for each update. the rest waits for the next one
                for (int numReceived = 0; numReceived < Defines.ServerMaxReceivePackets; numReceived++)
                {
                    Address from = default;
                    int packetBytes = 0;

                    if (_config.OverrideSendAndReceive)
                    {
                        packetBytes = _config.ReceivePacketOverride!(ref from, _receiveBuffer);
                    }
                    else
                    {
                        if (_socketIpv4 != null)
                            packetBytes = _socketIpv4.ReceivePacket(ref from, _receiveBuffer);

                        if (packetBytes == 0 && _socketIpv6 != null)
                            packetBytes = _socketIpv6.ReceivePacket(ref from, _receiveBuffer);
                    }

                    if (packetBytes == 0)
                        break;

                    if (packetBytes < 0)
                        continue;

                    ReadAndProcessPacket(in from, _receiveBuffer.AsSpan(0, packetBytes), currentTimestamp);
                }
            }
            else
            {
                _simulatorReceiveTimestamp = currentTimestamp;
                _config.Simulator.ReceivePackets(in _address, Defines.ServerMaxReceivePackets, _simulatorReceiveHandler);
            }
        }

        private void SendPackets()
        {
            if (!_running)
                return;

            for (int i = 0; i < _maxClients; i++)
            {
                if (_clientConnected[i] && !_clientLoopback[i] &&
                    _clientLastPacketSendTime[i] + (1.0 / Defines.PacketSendRate) <= _time)
                {
                    if (NetcodeLog.Enabled(LogLevel.Debug))
                        NetcodeLog.Debug($"server sent connection keep alive packet to client {i}\n");
                    SendKeepAlive(i);
                }
            }
        }

        private void CheckForTimeouts()
        {
            if (!_running)
                return;

            for (int i = 0; i < _maxClients; i++)
            {
                if (!_clientConnected[i])
                    continue;

                if (_clientTimeout[i] <= 0)
                    continue;

                if (_clientLoopback[i])
                    continue;

                if (_clientLastPacketReceiveTime[i] + _clientTimeout[i] <= _time)
                {
                    NetcodeLog.Info($"server timed out client {i}\n");
                    DisconnectClientInternal(i, sendDisconnectPackets: false, DisconnectReason.TimedOut);
                }
            }
        }

        /// <summary>Advance the server: receive and process packets, send keep-alives, run timeouts. Call every frame.</summary>
        public void Update(double time)
        {
            _time = time;
            ReceivePackets();
            SendPackets();
            CheckForTimeouts();
        }

        // --------------------------------------------------------------
        // public per-client accessors
        // --------------------------------------------------------------

        /// <summary>Is a client connected in this slot?</summary>
        public bool ClientConnected(int clientIndex)
        {
            if (!_running)
                return false;
            if (clientIndex < 0 || clientIndex >= _maxClients)
                return false;
            return _clientConnected[clientIndex];
        }

        /// <summary>Why the client in this slot was last disconnected (queryable from inside the disconnect callback).</summary>
        public DisconnectReason ClientDisconnectReason(int clientIndex)
        {
            if (!_running)
                return DisconnectReason.None;
            if (clientIndex < 0 || clientIndex >= _maxClients)
                return DisconnectReason.None;
            return _clientDisconnectReason[clientIndex];
        }

        /// <summary>The globally unique id of the client in this slot (0 when empty).</summary>
        public ulong ClientId(int clientIndex)
        {
            if (!_running)
                return 0;
            if (clientIndex < 0 || clientIndex >= _maxClients)
                return 0;
            return _clientId[clientIndex];
        }

        /// <summary>The address of the client in this slot (default when empty).</summary>
        public Address ClientAddress(int clientIndex)
        {
            if (!_running)
                return default;
            if (clientIndex < 0 || clientIndex >= _maxClients)
                return default;
            return _clientAddress[clientIndex];
        }

        /// <summary>The sequence number of the next packet the server will send to this client.</summary>
        public ulong NextPacketSequence(int clientIndex)
        {
            if (!_running)
                return 0;
            if (clientIndex < 0 || clientIndex >= _maxClients)
                return 0;
            if (!_clientConnected[clientIndex])
                return 0;
            return _clientSequence[clientIndex];
        }

        /// <summary>The 256 bytes of user data carried in the client's connect token.</summary>
        public ReadOnlySpan<byte> ClientUserData(int clientIndex)
        {
            if (!_running)
                return ReadOnlySpan<byte>.Empty;
            if (clientIndex < 0 || clientIndex >= _maxClients)
                return ReadOnlySpan<byte>.Empty;
            return _clientUserData.AsSpan(clientIndex * Protocol.UserDataBytes, Protocol.UserDataBytes);
        }

        /// <summary>Send a payload (1..MaxPacketSize bytes) to a connected client.</summary>
        public void SendPacket(int clientIndex, ReadOnlySpan<byte> packetData)
        {
            // zero byte payloads are not valid on the wire and would silently vanish at the receiver
            if (packetData.Length <= 0 || packetData.Length > Protocol.MaxPacketSize)
            {
                NetcodeLog.Error($"error: payload packet size is out of range ({packetData.Length})\n");
                return;
            }

            if (!_running)
                return;

            if (clientIndex < 0 || clientIndex >= _maxClients)
                return;

            if (!_clientConnected[clientIndex])
                return;

            if (!_clientLoopback[clientIndex])
            {
                // while unconfirmed, prefix each payload with a keep-alive so the client
                // learns its client index and max clients
                if (!_clientConfirmed[clientIndex])
                    SendKeepAlive(clientIndex);

                SendClientPacket(PacketType.ConnectionPayload, packetData, clientIndex);
            }
            else
            {
                _config.SendLoopbackPacket!(clientIndex, packetData, _clientSequence[clientIndex]++);
                _clientLastPacketSendTime[clientIndex] = _time;
            }
        }

        /// <summary>
        /// Pop the oldest received payload from a client into <paramref name="payload"/>
        /// (must be at least MaxPacketSize bytes). Returns the payload length, or -1
        /// when no packet is queued.
        /// </summary>
        public int ReceivePacket(int clientIndex, Span<byte> payload, out ulong sequence)
        {
            if (payload.Length < Protocol.MaxPacketSize)
                throw new ArgumentException($"payload must be at least {Protocol.MaxPacketSize} bytes", nameof(payload));

            sequence = 0;

            if (!_running)
                return -1;

            if (clientIndex < 0 || clientIndex >= _maxClients)
                return -1;

            if (!_clientConnected[clientIndex])
                return -1;

            return _clientPacketQueue[clientIndex].Pop(payload, out sequence);
        }

        // --------------------------------------------------------------
        // loopback
        // --------------------------------------------------------------

        /// <summary>Attach a loopback client to a slot: payloads flow through the loopback callbacks, no networking.</summary>
        public void ConnectLoopbackClient(int clientIndex, ulong clientId, ReadOnlySpan<byte> userData)
        {
            // the server sends to a loopback client only through this callback. without it the
            // first send would call a null pointer, so refuse the slot at all, in every build.
            if (_config.SendLoopbackPacket == null)
            {
                NetcodeLog.Error("error: a loopback client requires send_loopback_packet_callback\n");
                return;
            }

            if (!_running)
                return;

            if (clientIndex < 0 || clientIndex >= _maxClients)
                return;

            if (_clientConnected[clientIndex])
                return;

            _numConnectedClients++;

            _clientLoopback[clientIndex] = true;
            _clientConnected[clientIndex] = true;
            _clientConfirmed[clientIndex] = true;
            _clientEncryptionIndex[clientIndex] = -1;
            _clientId[clientIndex] = clientId;
            _clientSequence[clientIndex] = 0;
            _clientDisconnectReason[clientIndex] = DisconnectReason.None;
            _clientAddress[clientIndex] = default;
            _clientLastPacketSendTime[clientIndex] = _time;
            _clientLastPacketReceiveTime[clientIndex] = _time;

            Span<byte> slot = _clientUserData.AsSpan(clientIndex * Protocol.UserDataBytes, Protocol.UserDataBytes);
            if (userData.Length > 0)
                userData.CopyTo(slot);
            else
                slot.Clear();

            if (NetcodeLog.Enabled(LogLevel.Info))
                NetcodeLog.Info($"server connected loopback client {clientId:x16} in slot {clientIndex}\n");

            _config.OnClientConnectDisconnect?.Invoke(clientIndex, true);
        }

        /// <summary>Detach a loopback client from its slot.</summary>
        public void DisconnectLoopbackClient(int clientIndex)
        {
            if (!_running)
                return;

            if (clientIndex < 0 || clientIndex >= _maxClients)
                return;

            if (!_clientConnected[clientIndex] || !_clientLoopback[clientIndex])
                return;

            NetcodeLog.Info($"server disconnected loopback client {clientIndex}\n");

            _clientDisconnectReason[clientIndex] = DisconnectReason.ServerDisconnect;

            // match the remote disconnect path: mark the slot disconnected and count it out so a
            // re-entrant disconnect or stop is a no-op, keeping the rest of the slot readable in the callback
            _clientConnected[clientIndex] = false;
            _numConnectedClients--;

            _config.OnClientConnectDisconnect?.Invoke(clientIndex, false);

            ResetClientSlot(clientIndex);
        }

        /// <summary>Is the client in this slot a loopback client?</summary>
        public bool ClientLoopback(int clientIndex)
        {
            if (!_running)
                return false;
            if (clientIndex < 0 || clientIndex >= _maxClients)
                return false;
            return _clientLoopback[clientIndex];
        }

        /// <summary>Deliver a payload from a loopback client (the client side of the loopback pair calls this).</summary>
        public void ProcessLoopbackPacket(int clientIndex, ReadOnlySpan<byte> packetData, ulong packetSequence)
        {
            if (!_running)
                return;

            if (clientIndex < 0 || clientIndex >= _maxClients)
                return;

            if (!_clientConnected[clientIndex] || !_clientLoopback[clientIndex])
                return;

            if (packetData.Length <= 0 || packetData.Length > Protocol.MaxPacketSize)
                return;

            if (NetcodeLog.Enabled(LogLevel.Debug))
                NetcodeLog.Debug($"server processing loopback packet from client {clientIndex}\n");

            _clientLastPacketReceiveTime[clientIndex] = _time;

            _clientPacketQueue[clientIndex].Push(packetData, packetSequence);
        }

        /// <summary>Stop (if running) and release the sockets.</summary>
        public void Dispose()
        {
            if (_disposed)
                return;
            _disposed = true;
            try
            {
                Stop();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(_privateKey);
                CryptographicOperations.ZeroMemory(_config.PrivateKey);
            }
            _socketIpv4?.Dispose();
            _socketIpv6?.Dispose();
        }
    }
}
