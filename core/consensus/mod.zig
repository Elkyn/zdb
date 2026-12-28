pub const raft_log = @import("raft_log.zig");
pub const raft_snapshot = @import("raft_snapshot.zig");
pub const raft_transport = @import("raft_transport.zig");
pub const raft = @import("raft.zig");
pub const partition_router = @import("partition_router.zig");
pub const partition_migrator = @import("partition_migrator.zig");
pub const multi_raft = @import("multi_raft.zig");

pub const RaftLog = raft_log.RaftLog;
pub const HardState = raft_log.HardState;
pub const LogEntry = raft_log.LogEntry;
pub const EntryKind = raft_log.EntryKind;

pub const RaftSnapshot = raft_snapshot.RaftSnapshot;
pub const captureSnapshot = raft_snapshot.captureSnapshot;
pub const installSnapshot = raft_snapshot.installSnapshot;

pub const RaftRpcMessage = raft_transport.RaftRpcMessage;
pub const ChannelNetworkIO = raft_transport.ChannelNetworkIO;

pub const RaftNode = raft.RaftNode;
pub const RaftConfig = raft.RaftConfig;
pub const RaftCommand = raft.RaftCommand;
pub const Role = raft.Role;
pub const ProposalSubmitResult = raft.ProposalSubmitResult;
pub const BatchProposalOutcome = raft.BatchProposalOutcome;
pub const ProposalPollResult = raft.ProposalPollResult;
pub const ReadIndexStartResult = raft.ReadIndexStartResult;
pub const ReadIndexPollResult = raft.ReadIndexPollResult;
pub const FollowerReadOptions = raft.FollowerReadOptions;
pub const FollowerReadOutcome = raft.FollowerReadOutcome;
pub const FollowerFallbackReason = raft.FollowerFallbackReason;

pub const RouteEpoch = partition_router.RouteEpoch;
pub const RouteState = partition_router.RouteState;
pub const PartitionRoute = partition_router.PartitionRoute;
pub const ChildRouteSpec = partition_router.ChildRouteSpec;
pub const CursorVectorUpdate = partition_router.CursorVectorUpdate;
pub const RouteRefreshSignal = partition_router.RouteRefreshSignal;
pub const ResolvedRoute = partition_router.ResolvedRoute;
pub const ResolvedCollectionPartition = partition_router.ResolvedCollectionPartition;
pub const PartitionRouter = partition_router.PartitionRouter;

pub const PartitionSnapshot = partition_migrator.PartitionSnapshot;
pub const PartitionDeltaTail = partition_migrator.PartitionDeltaTail;
pub const MigrationOutcome = partition_migrator.MigrationOutcome;
pub const SplitOutcome = partition_migrator.SplitOutcome;
pub const PartitionMigrator = partition_migrator.PartitionMigrator;

pub const GroupConfig = multi_raft.GroupConfig;
pub const RaftGroupHost = multi_raft.RaftGroupHost;
pub const MultiRaftNode = multi_raft.MultiRaftNode;
pub const MultiRaftCluster = multi_raft.MultiRaftCluster;
pub const encodeMuxPacket = multi_raft.encodeMuxPacket;
pub const decodeMuxPacket = multi_raft.decodeMuxPacket;

test {
    _ = raft_log;
    _ = raft_snapshot;
    _ = raft_transport;
    _ = raft;
    _ = partition_router;
    _ = partition_migrator;
    _ = multi_raft;
    _ = @import("../sim/raft_dst.zig");
    _ = @import("../sim/multi_raft_dst.zig");
}
