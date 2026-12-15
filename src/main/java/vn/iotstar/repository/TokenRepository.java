package vn.iotstar.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import vn.iotstar.entity.Token;

import java.util.List;
import java.util.Optional;

@Repository
public interface TokenRepository extends JpaRepository<Token, Long> {
    Optional<Token> findByJti(String jti);

    Optional<Token> findByToken(String token);

    List<Token> findAllByUserIdOrderByIssuedAtDesc(Integer userId);

    List<Token> findAllByUserIdAndRevokedFalseAndExpiredFalse(Integer userId);

    List<Token> findTop50ByOrderByIssuedAtDesc();

    long countByRevokedFalseAndExpiredFalse();

    long countByRevokedTrue();

    long countByExpiredTrue();
}
