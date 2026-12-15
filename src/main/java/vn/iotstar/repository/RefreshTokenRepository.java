package vn.iotstar.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import vn.iotstar.entity.RefreshToken;

import java.util.List;
import java.util.Optional;

@Repository
public interface RefreshTokenRepository extends JpaRepository<RefreshToken, Long> {
    Optional<RefreshToken> findByToken(String token);

    List<RefreshToken> findAllByUserIdOrderByIssuedAtDesc(Integer userId);

    List<RefreshToken> findAllByUserIdAndRevokedFalse(Integer userId);

    List<RefreshToken> findTop50ByOrderByIssuedAtDesc();

    long countByRevokedFalse();
}
