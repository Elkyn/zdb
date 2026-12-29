const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");

const Value = model.Value;

pub const max_ast_depth: usize = 32;
pub const max_ast_nodes: usize = 256;

pub const Operation = enum(u8) {
    get = 0,
    list = 1,
    create = 2,
    update = 3,
    delete = 4,
};

pub const ParseError = error{
    UnsupportedRlsConstruct,
    UnexpectedToken,
    UnterminatedString,
    InvalidNumber,
    RuleTooComplex,
    OutOfMemory,
};

pub const BinaryOp = enum(u8) {
    eq, // ==
    neq, // !=
    lt, // <
    lte, // <=
    gt, // >
    gte, // >=
    in_op, // in
    and_op, // &&
    or_op, // ||
};

pub const IsMemberArgs = struct {
    org_expr: *const Expr,
    roles: []const []const u8, // empty = any role
};

pub const BinaryExpr = struct {
    op: BinaryOp,
    lhs: *const Expr,
    rhs: *const Expr,
};

pub const Expr = union(enum) {
    literal: Value,
    auth_obj: void,
    auth_uid: void,
    auth_authenticated: void,
    auth_claim: []const []const u8,
    path_var: []const u8, // name without leading '$'
    record_self: void,
    record_field: []const []const u8,
    new_record_self: void,
    new_record_field: []const []const u8,
    list: []const Expr,
    is_member: IsMemberArgs,
    not: *const Expr,
    binary: BinaryExpr,

    pub fn deinit(self: Expr, allocator: Allocator) void {
        switch (self) {
            .literal => |v| v.deinit(allocator),
            .auth_obj, .auth_uid, .auth_authenticated, .record_self, .new_record_self => {},
            .auth_claim, .record_field, .new_record_field => |segs| {
                for (segs) |s| allocator.free(s);
                allocator.free(segs);
            },
            .path_var => |name| allocator.free(name),
            .list => |items| {
                for (items) |item| item.deinit(allocator);
                allocator.free(items);
            },
            .is_member => |m| {
                m.org_expr.deinit(allocator);
                allocator.destroy(m.org_expr);
                for (m.roles) |r| allocator.free(r);
                allocator.free(m.roles);
            },
            .not => |inner| {
                inner.deinit(allocator);
                allocator.destroy(inner);
            },
            .binary => |b| {
                b.lhs.deinit(allocator);
                allocator.destroy(b.lhs);
                b.rhs.deinit(allocator);
                allocator.destroy(b.rhs);
            },
        }
    }

    pub fn clone(self: Expr, allocator: Allocator) Allocator.Error!Expr {
        return switch (self) {
            .literal => |v| .{ .literal = try v.clone(allocator) },
            .auth_obj => .auth_obj,
            .auth_uid => .auth_uid,
            .auth_authenticated => .auth_authenticated,
            .auth_claim => |segs| .{ .auth_claim = try cloneSegments(allocator, segs) },
            .path_var => |name| .{ .path_var = try allocator.dupe(u8, name) },
            .record_self => .record_self,
            .record_field => |segs| .{ .record_field = try cloneSegments(allocator, segs) },
            .new_record_self => .new_record_self,
            .new_record_field => |segs| .{ .new_record_field = try cloneSegments(allocator, segs) },
            .list => |items| blk: {
                const out = try allocator.alloc(Expr, items.len);
                var init_count: usize = 0;
                errdefer {
                    for (out[0..init_count]) |item| item.deinit(allocator);
                    allocator.free(out);
                }
                for (items, 0..) |item, i| {
                    out[i] = try item.clone(allocator);
                    init_count += 1;
                }
                break :blk .{ .list = out };
            },
            .is_member => |m| blk: {
                const org_ptr = try allocator.create(Expr);
                errdefer allocator.destroy(org_ptr);
                org_ptr.* = try m.org_expr.clone(allocator);
                errdefer org_ptr.deinit(allocator);
                const roles_copy = try cloneSegments(allocator, m.roles);
                break :blk .{ .is_member = .{ .org_expr = org_ptr, .roles = roles_copy } };
            },
            .not => |inner| blk: {
                const inner_ptr = try allocator.create(Expr);
                errdefer allocator.destroy(inner_ptr);
                inner_ptr.* = try inner.clone(allocator);
                break :blk .{ .not = inner_ptr };
            },
            .binary => |b| blk: {
                const lhs_ptr = try allocator.create(Expr);
                errdefer allocator.destroy(lhs_ptr);
                lhs_ptr.* = try b.lhs.clone(allocator);
                errdefer lhs_ptr.deinit(allocator);
                const rhs_ptr = try allocator.create(Expr);
                errdefer allocator.destroy(rhs_ptr);
                rhs_ptr.* = try b.rhs.clone(allocator);
                break :blk .{ .binary = .{ .op = b.op, .lhs = lhs_ptr, .rhs = rhs_ptr } };
            },
        };
    }
};

fn cloneSegments(allocator: Allocator, segs: []const []const u8) Allocator.Error![]const []const u8 {
    const out = try allocator.alloc([]const u8, segs.len);
    var init_count: usize = 0;
    errdefer {
        for (out[0..init_count]) |s| allocator.free(s);
        allocator.free(out);
    }
    for (segs, 0..) |s, i| {
        out[i] = try allocator.dupe(u8, s);
        init_count += 1;
    }
    return out;
}

pub const RawPolicy = struct {
    pattern: []const u8,
    can_get: ?[]const u8 = null,
    can_list: ?[]const u8 = null,
    can_create: ?[]const u8 = null,
    can_update: ?[]const u8 = null,
    can_delete: ?[]const u8 = null,
};

const TokenKind = enum {
    ident,
    path_var,
    string,
    int_lit,
    float_lit,
    kw_true,
    kw_false,
    kw_null,
    kw_in,
    dot,
    comma,
    l_paren,
    r_paren,
    l_bracket,
    r_bracket,
    bang,
    eq_eq,
    not_eq,
    lt,
    lte,
    gt,
    gte,
    and_and,
    or_or,
    eof,
};

const Token = struct {
    kind: TokenKind,
    lexeme: []const u8,
};

const Lexer = struct {
    src: []const u8,
    pos: usize = 0,

    fn skipWs(self: *Lexer) void {
        while (self.pos < self.src.len) {
            const c = self.src[self.pos];
            if (c == ' ' or c == '\t' or c == '\n' or c == '\r') {
                self.pos += 1;
            } else if (c == '/' and self.pos + 1 < self.src.len and self.src[self.pos + 1] == '/') {
                self.pos += 2;
                while (self.pos < self.src.len and self.src[self.pos] != '\n') : (self.pos += 1) {}
            } else {
                break;
            }
        }
    }

    fn nextToken(self: *Lexer) ParseError!Token {
        self.skipWs();
        if (self.pos >= self.src.len) return .{ .kind = .eof, .lexeme = "" };

        const start = self.pos;
        const c = self.src[self.pos];

        // Multi-char operators
        if (c == '=' and self.pos + 1 < self.src.len and self.src[self.pos + 1] == '=') {
            self.pos += 2;
            return .{ .kind = .eq_eq, .lexeme = self.src[start..self.pos] };
        }
        if (c == '!' and self.pos + 1 < self.src.len and self.src[self.pos + 1] == '=') {
            self.pos += 2;
            return .{ .kind = .not_eq, .lexeme = self.src[start..self.pos] };
        }
        if (c == '<' and self.pos + 1 < self.src.len and self.src[self.pos + 1] == '=') {
            self.pos += 2;
            return .{ .kind = .lte, .lexeme = self.src[start..self.pos] };
        }
        if (c == '>' and self.pos + 1 < self.src.len and self.src[self.pos + 1] == '=') {
            self.pos += 2;
            return .{ .kind = .gte, .lexeme = self.src[start..self.pos] };
        }
        if (c == '&' and self.pos + 1 < self.src.len and self.src[self.pos + 1] == '&') {
            self.pos += 2;
            return .{ .kind = .and_and, .lexeme = self.src[start..self.pos] };
        }
        if (c == '|' and self.pos + 1 < self.src.len and self.src[self.pos + 1] == '|') {
            self.pos += 2;
            return .{ .kind = .or_or, .lexeme = self.src[start..self.pos] };
        }

        // Explicitly reject multi-hop ref traversal arrow `->`
        if (c == '-' and self.pos + 1 < self.src.len and self.src[self.pos + 1] == '>') {
            return error.UnsupportedRlsConstruct;
        }

        switch (c) {
            '.' => {
                self.pos += 1;
                return .{ .kind = .dot, .lexeme = self.src[start..self.pos] };
            },
            ',' => {
                self.pos += 1;
                return .{ .kind = .comma, .lexeme = self.src[start..self.pos] };
            },
            '(' => {
                self.pos += 1;
                return .{ .kind = .l_paren, .lexeme = self.src[start..self.pos] };
            },
            ')' => {
                self.pos += 1;
                return .{ .kind = .r_paren, .lexeme = self.src[start..self.pos] };
            },
            '[' => {
                self.pos += 1;
                return .{ .kind = .l_bracket, .lexeme = self.src[start..self.pos] };
            },
            ']' => {
                self.pos += 1;
                return .{ .kind = .r_bracket, .lexeme = self.src[start..self.pos] };
            },
            '!' => {
                self.pos += 1;
                return .{ .kind = .bang, .lexeme = self.src[start..self.pos] };
            },
            '<' => {
                self.pos += 1;
                return .{ .kind = .lt, .lexeme = self.src[start..self.pos] };
            },
            '>' => {
                self.pos += 1;
                return .{ .kind = .gt, .lexeme = self.src[start..self.pos] };
            },
            '"', '\'' => {
                const quote = c;
                self.pos += 1;
                const str_start = self.pos;
                while (self.pos < self.src.len) {
                    const ch = self.src[self.pos];
                    if (ch == '\\') {
                        if (self.pos + 1 >= self.src.len) return error.UnterminatedString;
                        self.pos += 2;
                        continue;
                    }
                    if (ch == quote) {
                        const raw = self.src[str_start..self.pos];
                        self.pos += 1;
                        return .{ .kind = .string, .lexeme = raw };
                    }
                    self.pos += 1;
                }
                return error.UnterminatedString;
            },
            '$' => {
                self.pos += 1;
                if (self.pos >= self.src.len or !isIdentStart(self.src[self.pos])) {
                    return error.UnsupportedRlsConstruct;
                }
                const var_start = self.pos;
                while (self.pos < self.src.len and isIdentCont(self.src[self.pos])) : (self.pos += 1) {}
                return .{ .kind = .path_var, .lexeme = self.src[var_start..self.pos] };
            },
            else => {},
        }

        // Negative or positive numbers
        if (std.ascii.isDigit(c) or (c == '-' and self.pos + 1 < self.src.len and std.ascii.isDigit(self.src[self.pos + 1]))) {
            if (c == '-') self.pos += 1;
            while (self.pos < self.src.len and std.ascii.isDigit(self.src[self.pos])) : (self.pos += 1) {}
            var is_float = false;
            if (self.pos < self.src.len and self.src[self.pos] == '.') {
                is_float = true;
                self.pos += 1;
                if (self.pos >= self.src.len or !std.ascii.isDigit(self.src[self.pos])) {
                    return error.InvalidNumber;
                }
                while (self.pos < self.src.len and std.ascii.isDigit(self.src[self.pos])) : (self.pos += 1) {}
            }
            if (self.pos < self.src.len and (self.src[self.pos] == 'e' or self.src[self.pos] == 'E')) {
                is_float = true;
                self.pos += 1;
                if (self.pos < self.src.len and (self.src[self.pos] == '+' or self.src[self.pos] == '-')) self.pos += 1;
                if (self.pos >= self.src.len or !std.ascii.isDigit(self.src[self.pos])) {
                    return error.InvalidNumber;
                }
                while (self.pos < self.src.len and std.ascii.isDigit(self.src[self.pos])) : (self.pos += 1) {}
            }
            return .{
                .kind = if (is_float) .float_lit else .int_lit,
                .lexeme = self.src[start..self.pos],
            };
        }

        if (isIdentStart(c)) {
            while (self.pos < self.src.len and isIdentCont(self.src[self.pos])) : (self.pos += 1) {}
            const word = self.src[start..self.pos];
            if (std.mem.eql(u8, word, "true")) return .{ .kind = .kw_true, .lexeme = word };
            if (std.mem.eql(u8, word, "false")) return .{ .kind = .kw_false, .lexeme = word };
            if (std.mem.eql(u8, word, "null")) return .{ .kind = .kw_null, .lexeme = word };
            if (std.mem.eql(u8, word, "in")) return .{ .kind = .kw_in, .lexeme = word };
            if (isForbiddenKeyword(word)) return error.UnsupportedRlsConstruct;
            return .{ .kind = .ident, .lexeme = word };
        }

        // Unsupported operators like '+', '*', '/', '?', ':', '=', etc.
        return error.UnsupportedRlsConstruct;
    }
};

fn isIdentStart(c: u8) bool {
    return std.ascii.isAlphabetic(c) or c == '_';
}

fn isIdentCont(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '_';
}

fn isForbiddenKeyword(word: []const u8) bool {
    const forbidden = [_][]const u8{
        "for",
        "while",
        "loop",
        "fn",
        "function",
        "return",
        "let",
        "var",
        "const",
        "get",
        "getAfter",
        "exists",
        "existsAfter",
        "ref",
        "deref",
        "map",
        "filter",
        "all",
    };
    for (forbidden) |f| {
        if (std.mem.eql(u8, word, f)) return true;
    }
    return false;
}

const Parser = struct {
    allocator: Allocator,
    lexer: Lexer,
    current: Token,
    node_count: usize = 0,

    fn init(allocator: Allocator, src: []const u8) ParseError!Parser {
        var lexer = Lexer{ .src = src };
        const first = try lexer.nextToken();
        return .{
            .allocator = allocator,
            .lexer = lexer,
            .current = first,
        };
    }

    fn advance(self: *Parser) ParseError!Token {
        const prev = self.current;
        self.current = try self.lexer.nextToken();
        return prev;
    }

    fn bumpNode(self: *Parser, depth: usize) ParseError!void {
        if (depth > max_ast_depth) return error.RuleTooComplex;
        self.node_count += 1;
        if (self.node_count > max_ast_nodes) return error.RuleTooComplex;
    }

    fn parseOr(self: *Parser, depth: usize) ParseError!Expr {
        try self.bumpNode(depth);
        var lhs = try self.parseAnd(depth + 1);
        errdefer lhs.deinit(self.allocator);

        while (self.current.kind == .or_or) {
            _ = try self.advance();
            try self.bumpNode(depth);
            var rhs = try self.parseAnd(depth + 1);
            errdefer rhs.deinit(self.allocator);
            lhs = try self.makeBinary(.or_op, lhs, rhs);
        }
        return lhs;
    }

    fn parseAnd(self: *Parser, depth: usize) ParseError!Expr {
        try self.bumpNode(depth);
        var lhs = try self.parseComparison(depth + 1);
        errdefer lhs.deinit(self.allocator);

        while (self.current.kind == .and_and) {
            _ = try self.advance();
            try self.bumpNode(depth);
            var rhs = try self.parseComparison(depth + 1);
            errdefer rhs.deinit(self.allocator);
            lhs = try self.makeBinary(.and_op, lhs, rhs);
        }
        return lhs;
    }

    fn parseComparison(self: *Parser, depth: usize) ParseError!Expr {
        try self.bumpNode(depth);
        var lhs = try self.parseUnary(depth + 1);
        errdefer lhs.deinit(self.allocator);

        const op_opt: ?BinaryOp = switch (self.current.kind) {
            .eq_eq => .eq,
            .not_eq => .neq,
            .lt => .lt,
            .lte => .lte,
            .gt => .gt,
            .gte => .gte,
            .kw_in => .in_op,
            else => null,
        };
        if (op_opt) |op| {
            _ = try self.advance();
            try self.bumpNode(depth);
            var rhs = try self.parseUnary(depth + 1);
            errdefer rhs.deinit(self.allocator);
            lhs = try self.makeBinary(op, lhs, rhs);
        }
        return lhs;
    }

    fn parseUnary(self: *Parser, depth: usize) ParseError!Expr {
        try self.bumpNode(depth);
        if (self.current.kind == .bang) {
            _ = try self.advance();
            var inner = try self.parseUnary(depth + 1);
            errdefer inner.deinit(self.allocator);
            const ptr = try self.allocator.create(Expr);
            ptr.* = inner;
            return .{ .not = ptr };
        }
        return self.parsePrimary(depth + 1);
    }

    fn parsePrimary(self: *Parser, depth: usize) ParseError!Expr {
        try self.bumpNode(depth);
        switch (self.current.kind) {
            .l_paren => {
                _ = try self.advance();
                var inner = try self.parseOr(depth + 1);
                errdefer inner.deinit(self.allocator);
                if (self.current.kind != .r_paren) return error.UnexpectedToken;
                _ = try self.advance();
                return inner;
            },
            .l_bracket => {
                _ = try self.advance();
                var items: std.ArrayList(Expr) = .empty;
                errdefer {
                    for (items.items) |it| it.deinit(self.allocator);
                    items.deinit(self.allocator);
                }
                if (self.current.kind != .r_bracket) {
                    while (true) {
                        var elem = try self.parseUnary(depth + 1);
                        {
                            errdefer elem.deinit(self.allocator);
                            try items.append(self.allocator, elem);
                        }
                        if (self.current.kind == .comma) {
                            _ = try self.advance();
                            continue;
                        }
                        break;
                    }
                }
                if (self.current.kind != .r_bracket) return error.UnexpectedToken;
                _ = try self.advance();
                return .{ .list = try items.toOwnedSlice(self.allocator) };
            },
            .kw_null => {
                _ = try self.advance();
                return .{ .literal = .null };
            },
            .kw_true => {
                _ = try self.advance();
                return .{ .literal = .{ .boolean = true } };
            },
            .kw_false => {
                _ = try self.advance();
                return .{ .literal = .{ .boolean = false } };
            },
            .int_lit => {
                const tok = try self.advance();
                const v = std.fmt.parseInt(i64, tok.lexeme, 10) catch return error.InvalidNumber;
                return .{ .literal = .{ .int64 = v } };
            },
            .float_lit => {
                const tok = try self.advance();
                const v = std.fmt.parseFloat(f64, tok.lexeme) catch return error.InvalidNumber;
                return .{ .literal = .{ .float64 = v } };
            },
            .string => {
                const tok = try self.advance();
                const unescaped = try unescapeStringAlloc(self.allocator, tok.lexeme);
                return .{ .literal = .{ .string = unescaped } };
            },
            .path_var => {
                const tok = try self.advance();
                if (self.current.kind == .l_paren or self.current.kind == .dot or self.current.kind == .l_bracket) {
                    return error.UnsupportedRlsConstruct;
                }
                return .{ .path_var = try self.allocator.dupe(u8, tok.lexeme) };
            },
            .ident => {
                const tok = try self.advance();
                if (std.mem.eql(u8, tok.lexeme, "isMember")) {
                    return self.parseIsMember(depth + 1);
                }
                // Any other function call (including user functions or macros) is strictly rejected.
                if (self.current.kind == .l_paren) {
                    return error.UnsupportedRlsConstruct;
                }
                return self.parseMemberAccess(tok.lexeme);
            },
            else => return error.UnexpectedToken,
        }
    }

    fn parseIsMember(self: *Parser, depth: usize) ParseError!Expr {
        if (self.current.kind != .l_paren) return error.UnexpectedToken;
        _ = try self.advance();

        var org_expr = try self.parseUnary(depth + 1);
        errdefer org_expr.deinit(self.allocator);

        // Validate org_expr is a safe single-step value (path_var, string literal, auth_claim, record_field, new_record_field)
        switch (org_expr) {
            .path_var, .literal, .auth_claim, .record_field, .new_record_field => {},
            else => return error.UnsupportedRlsConstruct,
        }

        var roles: std.ArrayList([]const u8) = .empty;
        errdefer {
            for (roles.items) |r| self.allocator.free(r);
            roles.deinit(self.allocator);
        }

        if (self.current.kind == .comma) {
            _ = try self.advance();
            if (self.current.kind == .string) {
                const rtok = try self.advance();
                const r_str = try unescapeStringAlloc(self.allocator, rtok.lexeme);
                errdefer self.allocator.free(r_str);
                try roles.append(self.allocator, r_str);
            } else if (self.current.kind == .l_bracket) {
                _ = try self.advance();
                if (self.current.kind != .r_bracket) {
                    while (true) {
                        if (self.current.kind != .string) return error.UnsupportedRlsConstruct;
                        const rtok = try self.advance();
                        {
                            const r_str = try unescapeStringAlloc(self.allocator, rtok.lexeme);
                            errdefer self.allocator.free(r_str);
                            try roles.append(self.allocator, r_str);
                        }
                        if (self.current.kind == .comma) {
                            _ = try self.advance();
                            continue;
                        }
                        break;
                    }
                }
                if (self.current.kind != .r_bracket) return error.UnexpectedToken;
                _ = try self.advance();
            } else {
                return error.UnsupportedRlsConstruct;
            }
        }

        if (self.current.kind != .r_paren) return error.UnexpectedToken;
        _ = try self.advance();

        const org_ptr = try self.allocator.create(Expr);
        errdefer self.allocator.destroy(org_ptr);
        const owned_roles = try roles.toOwnedSlice(self.allocator);
        org_ptr.* = org_expr;
        return .{
            .is_member = .{
                .org_expr = org_ptr,
                .roles = owned_roles,
            },
        };
    }

    fn parseMemberAccess(self: *Parser, root: []const u8) ParseError!Expr {
        var segs: std.ArrayList([]const u8) = .empty;
        errdefer {
            for (segs.items) |s| self.allocator.free(s);
            segs.deinit(self.allocator);
        }

        while (self.current.kind == .dot) {
            _ = try self.advance();
            if (self.current.kind != .ident) return error.UnexpectedToken;
            const seg = try self.advance();
            // Reject method calls like `.matches(...)`, `.exists(...)`, `.get(...)`
            if (self.current.kind == .l_paren) return error.UnsupportedRlsConstruct;
            // Reject CEL macro / indexing syntax
            if (isForbiddenKeyword(seg.lexeme)) return error.UnsupportedRlsConstruct;
            {
                const seg_dup = try self.allocator.dupe(u8, seg.lexeme);
                errdefer self.allocator.free(seg_dup);
                try segs.append(self.allocator, seg_dup);
            }
        }

        // Reject dynamic bracket indexing like `record["foo"]` or `auth.claims[k]`
        if (self.current.kind == .l_bracket) return error.UnsupportedRlsConstruct;

        if (std.mem.eql(u8, root, "auth")) {
            if (segs.items.len == 0) {
                segs.deinit(self.allocator);
                return .auth_obj;
            }
            if (segs.items.len == 1 and std.mem.eql(u8, segs.items[0], "uid")) {
                self.allocator.free(segs.items[0]);
                segs.deinit(self.allocator);
                return .auth_uid;
            }
            if (segs.items.len == 1 and std.mem.eql(u8, segs.items[0], "authenticated")) {
                self.allocator.free(segs.items[0]);
                segs.deinit(self.allocator);
                return .auth_authenticated;
            }
            if (std.mem.eql(u8, segs.items[0], "claims") and segs.items.len >= 2) {
                // Drop leading "claims" segment so auth_claim stores claim path segments directly
                self.allocator.free(segs.items[0]);
                const remaining = segs.items.len - 1;
                std.mem.copyForwards([]const u8, segs.items[0..remaining], segs.items[1..]);
                segs.items.len = remaining;
                return .{ .auth_claim = try segs.toOwnedSlice(self.allocator) };
            }
            return error.UnsupportedRlsConstruct;
        }

        if (std.mem.eql(u8, root, "record")) {
            if (segs.items.len == 0) {
                segs.deinit(self.allocator);
                return .record_self;
            }
            return .{ .record_field = try segs.toOwnedSlice(self.allocator) };
        }

        if (std.mem.eql(u8, root, "newRecord")) {
            if (segs.items.len == 0) {
                segs.deinit(self.allocator);
                return .new_record_self;
            }
            return .{ .new_record_field = try segs.toOwnedSlice(self.allocator) };
        }

        // Any other root identifier (unbound vars, `request`, `resource`, `math`, etc.) is rejected.
        return error.UnsupportedRlsConstruct;
    }

    fn makeBinary(self: *Parser, op: BinaryOp, lhs: Expr, rhs: Expr) Allocator.Error!Expr {
        const lhs_ptr = try self.allocator.create(Expr);
        errdefer self.allocator.destroy(lhs_ptr);
        lhs_ptr.* = lhs;
        const rhs_ptr = try self.allocator.create(Expr);
        rhs_ptr.* = rhs;
        return .{ .binary = .{ .op = op, .lhs = lhs_ptr, .rhs = rhs_ptr } };
    }
};

fn unescapeStringAlloc(allocator: Allocator, raw: []const u8) ParseError![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var i: usize = 0;
    while (i < raw.len) : (i += 1) {
        if (raw[i] == '\\') {
            i += 1;
            if (i >= raw.len) return error.UnterminatedString;
            const ch: u8 = switch (raw[i]) {
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                '\\' => '\\',
                '"' => '"',
                '\'' => '\'',
                else => return error.UnsupportedRlsConstruct,
            };
            try out.append(allocator, ch);
        } else {
            try out.append(allocator, raw[i]);
        }
    }
    return out.toOwnedSlice(allocator);
}

/// Parses a strict CEL V1 subset rule expression into an owned `Expr` AST.
/// Rejects `get()`, loops, user functions, and multi-hop traversals at compile time with `error.UnsupportedRlsConstruct`.
pub fn parseRule(allocator: Allocator, expr_src: []const u8) ParseError!Expr {
    var parser = try Parser.init(allocator, expr_src);
    var expr = try parser.parseOr(0);
    errdefer expr.deinit(allocator);
    if (parser.current.kind != .eof) return error.UnexpectedToken;
    return expr;
}
